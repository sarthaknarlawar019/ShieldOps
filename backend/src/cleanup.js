import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { Repository, Review, Scan } from './models.js'
import { currentFindings } from './metrics.js'
import { jobOptions, scanQueue } from './queue.js'
import { withRepositoryWrite } from './repositories.js'
import { historyStep, validateTarget } from './history.js'
import { branchFor, sourceFor } from './sources.js'

const steps = {
  backup: ['ready', 'backed-up', 'Backup failed. Check repository access, storage and the scanned branch tip.'],
  preview: ['backed-up', 'previewed', 'Preview failed. Check backup integrity and the historical path.'],
  clean: ['previewed', 'cleaned', 'Local rewrite failed. The registered branch has not been published.'],
  publish: ['cleaned', 'published', 'Publication could not be confirmed. Check the repository-specific write credential, branch protection and remote tip.'],
  rescan: ['published', 'verifying', 'Verification could not start. Retry the rescan.'],
}
const inputSchema = z.discriminatedUnion('action', [
  z.object({ action: z.literal('backup'), rotated: z.literal(true) }).strict(),
  z.object({ action: z.literal('preview') }).strict(),
  z.object({ action: z.literal('clean'), approved: z.literal(true), rotated: z.literal(true), backup: z.string().regex(/^[a-f0-9]{64}$/) }).strict(),
  z.object({ action: z.literal('publish'), confirmation: z.string().min(1), rewritten: z.string().min(1) }).strict(),
  z.object({ action: z.literal('rescan') }).strict(),
])
const timeout = 300000
const planField = fingerprint => 'cleanupPlan.' + fingerprint
const latest = async (repo, fingerprint) => (await currentFindings([repo._id])).get(String(repo._id))?.find(f => f.fingerprint === fingerprint)

async function baseline(repo, plan) {
  const row = await latest(repo, plan.fingerprint)
  return row?.exposure === 'history' && row.state !== 'fixed' && row.commit === plan.commit && row.path === plan.path &&
    row.scannedRevision === plan.revision && repo.source === plan.source && (!repo.branch || repo.branch === plan.branch)
}

async function describe(plan, repo) {
  const { id, state, action, error, backup, backedUpAt, changes, commits, files, rewritten, publishedAt, verification, branch, revision } = plan
  const output = { id, state, action, error, backup, backedUpAt, changes, commits, files, rewritten, publishedAt, verification,
    repository: repo.name, source: repo.source, branch, revision }
  if (state === 'cleaned' && repo.kind === 'github' && process.env.PUBLISH_READY_ID !== undefined &&
      process.env.PUBLISH_READY_ID !== String(repo._id)) output.needsPublishSetup = String(repo._id)
  if (state === 'verifying' && verification) {
    const scan = await Scan.findOne({ _id: verification, repository: repo._id }).select('+findings').lean().orFail()
    output.progress = scan.progress
    if (['completed','partial','failed','canceled'].includes(scan.status)) {
      const fixed = ['completed','partial'].includes(scan.status) && scan.revision === rewritten &&
        scan.results.some(r => r.tool === 'gitleaks' && ['PASSED','FINDINGS'].includes(r.status)) &&
        scan.findings.some(f => f.fingerprint === plan.fingerprint && f.state === 'fixed' && f.newlyResolved)
      const verified = fixed && await Review.exists({ repository: repo._id, action: 'approve', fingerprint: plan.fingerprint, verifiedScan: scan._id })
      if (verified && (await latest(repo,plan.fingerprint))?.state === 'fixed') output.state = 'verified'
      else if (!fixed || Date.now() - scan.updatedAt.getTime() > 10000) {
        output.state = 'unverified'
        output.error = 'Verification failed or is incomplete. Review the new scan before retrying.'
      }
    }
  }
  return output
}

export function mountCleanup(api) {
  const path = '/scans/:id/findings/:fingerprint/cleanup'
  async function handle(req, res) {
    const { id: requested, fingerprint } = req.params
    if (!/^[a-f0-9]{64}$/.test(fingerprint)) return res.status(404).json({ error: 'Invalid finding.' })
    const input = req.method === 'POST' ? inputSchema.parse(req.body) : null
    const source = await Scan.findOne({ _id: requested, repository: res.locals.scope }).select('repository').lean().orFail()
    return withRepositoryWrite(source.repository, async () => {
      const repo = await Repository.findOne({ _id: source.repository, ...res.locals.ownership, deletingAt: null }).lean().orFail()
      const scan = await Scan.findOne({ _id: requested, repository: repo._id }).select('+findings').lean().orFail()
      const row = scan.findings.find(f => f.fingerprint === fingerprint && f.scanner === 'gitleaks' && f.exposure === 'history' && f.state !== 'fixed')
      if (!row) return res.status(404).json({ error: 'History-only finding required.' })
      // Rescanning an unchanged tip creates a new scan ID. Resume the most
      // advanced matching operation, including when older scans have backups.
      const field = planField(fingerprint)
      const saved = await Scan.findOne({
        repository: repo._id, revision: scan.revision,
        [field + '.source']: repo.source, [field + '.branch']: scan.inventory?.branch,
        [field + '.revision']: scan.revision, [field + '.commit']: row.commit,
        [field + '.path']: row.path, [field + '.fingerprint']: fingerprint,
      }).sort({ [field + '.publishedAt']: -1, [field + '.approvedAt']: -1,
        [field + '.backedUpAt']: -1, [field + '.startedAt']: -1 }).select('+cleanupPlan').lean()
      const id = saved ? String(saved._id) : requested
      let plan = saved?.cleanupPlan?.[fingerprint]
      if (!plan) {
        plan = { id: randomUUID(), fingerprint, branch: scan.inventory?.branch, revision: scan.revision, source: repo.source,
          state: 'ready', path: row.path, commit: row.commit }
      }
      try { sourceFor(repo.kind, repo.source); validateTarget(plan) }
      catch { return res.status(400).json({ error: 'The scanned branch or historical path is unsupported.' }) }
      if (plan.action && Date.now() - plan.startedAt.getTime() > timeout + 60000) {
        plan.action = null
        plan.error = 'Operation timed out. Check the branch before trying again.'
      }
      const status = await describe(plan, repo)
      if (!input) return res.json(status)
      const { action } = input
      if (plan.action || (steps[action][0] !== plan.state && !(action === 'rescan' && status.state === 'unverified'))) {
        return res.status(409).json({ error: 'The workflow changed. Reopen this finding.' })
      }
      if (action !== 'rescan' && !await baseline(repo, plan)) return res.status(409).json({ error: 'The branch or finding changed. Review the latest Gitleaks result.' })
      if (action === 'backup') plan.rotated = true
      if (action === 'clean') {
        if (input.backup !== plan.backup) return res.status(409).json({ error: 'Backup changed. Review again.' })
        plan.approvedAt = new Date()
      }
      if (action === 'publish') {
        if (input.confirmation !== 'PUBLISH ' + repo.source + '/' + plan.branch || input.rewritten !== plan.rewritten) {
          return res.status(400).json({ error: 'The publication confirmation does not match the preview.' })
        }
        plan.publishApprovedAt = new Date()
      }
      const jobId = randomUUID()
      Object.assign(plan, { action, jobId, startedAt: new Date(), error: null })
      await Scan.updateOne({ _id: id }, { $set: { [field]: plan } })
      try {
        await scanQueue.add('history', { id, fingerprint, ...res.locals.ownership }, { ...jobOptions, jobId, attempts: 1 })
      } catch {
        await Scan.updateOne({ _id: id, [field + '.jobId']: jobId }, { $set: { [field + '.action']: null } })
        return res.status(503).json({ error: 'The cleanup queue is unavailable.' })
      }
      res.status(202).json(await describe(plan, repo))
    })
  }
  api.get(path, handle)
  api.post(path, handle)
}

export async function runCleanup(job) {
  const { id, owner, ownerId, fingerprint } = job.data
  if (!owner || !ownerId || !/^[a-f0-9]{64}$/.test(fingerprint)) throw new Error('Invalid cleanup request')
  const field = planField(fingerprint)
  const filter = { _id: id, [field + '.jobId']: job.id }
  const scan = await Scan.findOne(filter).select('+cleanupPlan').lean().orFail()
  const plan = scan.cleanupPlan[fingerprint]
  const action = plan.action
  if (!action || plan.claimed === job.id) return
  const save = async () => {
    const update = await Scan.updateOne(filter, { $set: { [field]: plan } })
    if (!update.matchedCount) throw new Error('Operation expired')
  }
  try {
    const repo = await Repository.findOne({ _id: scan.repository, owner, ownerId, deletingAt: null }).select('+owner +localAccount').orFail()
    if (Date.now() - plan.startedAt.getTime() > timeout || repo.source !== plan.source || (repo.branch && branchFor(repo.branch) !== plan.branch)) throw new Error('Stale plan')
    plan.claimed = job.id
    await save()
    if (action !== 'rescan') {
      if (!await baseline(repo, plan)) throw new Error('Finding changed')
      const result = await historyStep(action, plan, repo, AbortSignal.timeout(timeout))
      Object.assign(plan, result, { state: steps[action][1] })
    }
    if (plan.state === 'published' || action === 'rescan') {
      plan.state = 'published'
      await save()
      // The rewrite preserves the tree. Include the mandatory checks for it,
      // leaving optional integrations out of this automatic rescan.
      const required = (scan.inventory?.plan || []).filter(item => item.level === 'Required').map(item => item.tool)
      const next = await Scan.create({ repository: repo._id, tools: [...new Set(['gitleaks', ...required])], status: 'queued', progress: 0,
        cleanup: { fingerprint, revision: plan.rewritten, backup: plan.backup, approvedAt: plan.approvedAt, rotated: plan.rotated, commit: plan.commit, branch: plan.branch } })
      try {
        await scanQueue.add('scan', { id: next.id, owner, ownerId }, { ...jobOptions, jobId: next.id, attempts: 2 })
      } catch {
        await Scan.updateOne({ _id: next.id, status: 'queued' }, { status: 'failed', error: 'Could not queue verification.' })
        throw new Error('Queue failed')
      }
      plan.verification = next.id
      plan.state = 'verifying'
    }
  } catch {
    plan.error = plan.state === 'published' ? steps.rescan[2] : steps[action][2]
    if (action === 'backup') plan.id = randomUUID()
  }
  plan.action = null
  await save()
}
