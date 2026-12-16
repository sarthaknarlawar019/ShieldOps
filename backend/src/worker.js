import { remediationOrder } from './evidence.js'
import { runCleanup } from './cleanup.js'
import { posture } from './posture.js'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { Worker } from 'bullmq'
import { writeFile } from 'node:fs/promises'
import mongoose from 'mongoose'
import { config, connectDatabase } from './config.js'
import { Report, Repository, Review, Scan } from './models.js'
import { currentFindings } from './metrics.js'
import { successfulChecks, compareFindings } from './findings.js'
import { run, gitChanges, scanTool, withSnapshot } from './scanners.js'
import { renderReport } from './report.js'
import { dependencyHealth, inspectionQueue, reportQueue, scanQueue } from './queue.js'

await connectDatabase()
await scanQueue.setGlobalConcurrency(1)

function ownedRepository(id, job) {
  // Jobs already queued during upgrade retain their immutable repository reference.
  const owner = job.data.owner || { $type: 'string', $ne: '' }
  return Repository.findOne({ _id: id, owner, ...(job.data.ownerId && { ownerId: job.data.ownerId }) }).select('+owner +localAccount').orFail()
}

async function inspect(job) {
  const repository = await ownedRepository(job.data.repository, job)
  if (repository.deletingAt) throw new Error('Repository unavailable')
  return withSnapshot(repository, AbortSignal.timeout(42000), (_source, _revision, _directory, inventory) => inventory, { inspection: true })
}

async function runScan(job) {
  if (job.name === 'history') return runCleanup(job)
  const execution = randomUUID()
  const scan = await Scan.findOneAndUpdate({ _id: job.data.id, status: { $in: ['queued', 'running'] } }, {
    status: 'running', progress: 0, results: [], execution, $unset: { inventory: 1, revision: 1 },
  }, { returnDocument: 'after' }).select('+cleanup')
  if (!scan) return

  const cancel = new AbortController()
  const filter = { _id: scan.id, status: 'running', execution }
  const watcher = setInterval(() => {
    Scan.exists(filter).then((active) => { if (!active) cancel.abort() }).catch(() => console.error('Scan state check failed'))
  }, 800)

  try {
    const repository = await ownedRepository(scan.repository, job)
    if (repository.deletingAt) {
      await Scan.updateOne(filter, { status: 'canceled' })
      return
    }
    await withSnapshot(repository, cancel.signal, async (snapshot, revision, directory, inventory, imagePath) => {
      const cleanup = scan.cleanup
      if (cleanup && (cleanup.revision !== revision || cleanup.branch !== inventory.branch)) throw new Error('Git snapshot changed before cleanup verification. Rescan the registered branch.')
      let cleaned
      const earlier = { repository: scan.repository, $or: [{ createdAt: { $lt: scan.createdAt } }, { createdAt: scan.createdAt, _id: { $lt: scan._id } }], status: { $in: ['completed', 'partial'] } }
      if (revision) {
        const previous = await Scan.findOne({ ...earlier, revision: { $regex: /^[a-f0-9]{40,64}$/ } })
          .sort({ createdAt: -1, _id: -1 }).select('revision inventory.branch inventory.changes.tree').lean()
        inventory.changes = await gitChanges(join(directory, 'checkout'), revision, previous, cancel.signal)
      }
      await Scan.updateOne(filter, { revision, inventory })
      const findings = []
      const results = []
      let sbom
      for (const tool of scan.tools) {
        cancel.signal.throwIfAborted()
        const recommendation = inventory.plan.find((item) => item.tool === tool)
        if (['Disabled', 'Not Applicable'].includes(recommendation.level)) {
          results.push({ tool, status: recommendation.level.toUpperCase(), error: recommendation.reason })
          continue
        }
        try {
          if (['image', 'scout'].includes(tool) && inventory.archiveError) throw new Error(inventory.archiveError)
          const output = await scanTool(tool, snapshot, directory, cancel.signal, repository.id, {
            repositorySource: repository.source, revision, imagePath, inventory,
            progress: (phase) => Scan.updateOne(filter, { results: [...results, { tool, status: 'running', phase }] }),
          })
          const observations = tool === 'sonarqube' ? output.findings : output
          if (tool === 'sbom') sbom = output
          else {
            if (observations.length > 400) throw new Error('Scanner exceeded the 400-finding storage limit')
            const previous = await Scan.findOne({
              ...earlier, results: { $elemMatch: { tool, status: { $in: successfulChecks } } },
            }).sort({ createdAt: -1, _id: -1 }).select('+findings').lean()
            const history = (previous?.findings || []).filter((finding) => finding.scanner === tool)
            const compared = compareFindings(history, observations)
            if (cleanup && tool === 'gitleaks') {
              const target = compared.find(f => f.fingerprint === cleanup.fingerprint && f.exposure === 'prior')
              const checkout = join(directory, 'checkout')
              const fullHistory = (await run('git', ['rev-parse', '--is-shallow-repository'], checkout, cancel.signal)).trim() === 'false'
              const commits = await run('git', ['rev-list', revision], checkout, cancel.signal)
              if (fullHistory && target && cleanup.rotated && cleanup.backup && target.commit === cleanup.commit &&
                  !commits.split(/\s+/).includes(cleanup.commit) && !observations.some(f => f.rule === target.rule && f.path === target.path)) {
                Object.assign(target, { state: 'fixed', exposure: 'resolved', newlyResolved: true, removedFromSource: false })
              }
            }
            if (Buffer.byteLength(JSON.stringify([...findings, ...compared])) > 10 * 1024 * 1024) throw new Error('Scanner history exceeded the scan storage limit')
            findings.push(...compared)
            if (cleanup && tool === 'gitleaks') cleaned = compared.find(f => f.fingerprint === cleanup.fingerprint && f.newlyResolved)
          }
          results.push({
            tool, status: Array.isArray(observations) && observations.length ? 'FINDINGS' : 'PASSED', count: Array.isArray(observations) ? observations.length : output.components?.length || 0,
            ...(tool === 'sonarqube' && { qualityGate: output.qualityGate, analysisId: output.analysisId, analyzedRevision: output.analyzedRevision }),
          })
        } catch (error) {
          cancel.signal.throwIfAborted()
          const message = !(error instanceof SyntaxError) && /^(?:eslint|semgrep|trivy|gitleaks|node|Scanner|Semgrep|Invalid|Place|Docker Scout|SonarQube)/i.test(error.message) ? error.message.slice(0, 200) : 'Scanner output could not be processed'
          results.push({ tool, status: 'FAILED', unavailable: /unavailable/i.test(message), error: message })
        }
        await Scan.updateOne(filter, { results, progress: Math.round(results.length * 100 / scan.tools.length) })
      }

      const successful = results.filter((result) => result.status !== 'FAILED').length
      const status = successful === results.length ? 'completed' : results.some(result => successfulChecks.includes(result.status)) ? 'partial' : 'failed'
      const kept = await Scan.updateOne(filter, { revision, inventory, findings, sbom, results, status, progress: 100 })
      if (!kept.modifiedCount) return
      if (cleaned && status === 'completed') {
        await Review.updateOne({ repository: scan.repository, fingerprint: cleaned.fingerprint, action: 'approve' }, {
          $set: { verifiedScan: scan._id, appliedAt: scan.createdAt, approvedAt: cleanup.approvedAt, reviewer: repository.owner,
            note: 'Revoke or rotate the credential and remove it from source control' },
        }, { upsert: true })
      }
      const fixed = findings.filter((finding) => finding.state === 'fixed').map((finding) => finding.fingerprint)
      await Review.updateMany({
        repository: scan.repository, action: 'approve', updatedAt: { $lte: scan.createdAt },
        verifiedScan: { $exists: false }, fingerprint: { $in: fixed },
        // Code approvals need a recorded application. Credential plans and
        // verification-only requests have no source patch to apply.
        $or: [{ appliedAt: { $lt: scan.createdAt } }, { original: { $in: [null, ''] }, proposed: { $in: [null, ''] } }],
      }, { verifiedScan: scan.id })
      const reopened = findings.filter((finding) => finding.state !== 'fixed').map((finding) => finding.fingerprint)
      await Review.updateMany({ repository: scan.repository, action: 'approve', fingerprint: { $in: reopened } }, { $unset: { verifiedScan: 1 } })
    })
  } catch (error) {
    if (!cancel.signal.aborted && job.attemptsMade + 1 >= job.opts.attempts) {
      await Scan.updateOne(filter, { status: 'failed', error: error.message.startsWith('Git snapshot') ? error.message : 'Repository snapshot or scan processing failed. Check source availability and size limits.' })
    }
    if (!cancel.signal.aborted) throw error
  } finally {
    clearInterval(watcher)
    // Reporting cannot change the terminal scanner result.
    await savePosture(scan.id).catch(() => console.error('Could not store local posture for scan', scan.id))
  }
}

async function savePosture(id) {
  const scan = await Scan.findOne({ _id: id, status: { $in: ['completed','partial','failed'] } }).select('+findings +sbom').lean()
  if (!scan) return
  const [repo, reviews, groups] = await Promise.all([
    Repository.findById(scan.repository).lean().orFail(), Review.find({ repository: scan.repository }).lean(), currentFindings([scan.repository]),
  ])
  const report = posture(scan, repo.threshold, reviews, groups.get(String(scan.repository)) || [])
  report.order = await remediationOrder(scan)
  await Scan.updateOne({ _id: id }, { posture: report })
}

async function runReport(job) {
  const report = await Report.findOneAndUpdate({ _id: job.data.id, status: { $in: ['queued', 'running'] } }, { status: 'running' }, { returnDocument: 'after' })
  if (!report) return
  try {
    const scan = await Scan.findById(report.scan).select('+findings +sbom').lean().orFail()
    const [repository, reviews, previous] = await Promise.all([
      ownedRepository(scan.repository, job), Review.find({ repository: scan.repository }).lean(),
      Scan.findOne({ repository: scan.repository, createdAt: { $lt: scan.createdAt }, status: { $in: ['completed', 'partial'] } }).sort({ createdAt: -1, _id: -1 }).select('+findings').lean(),
    ])
    const current = (await currentFindings([scan.repository])).get(String(scan.repository))
    const pdf = await renderReport({ current, scan, repository, reviews, format: report.format, previous })
    await Report.updateOne({ _id: report.id }, { pdf, status: 'completed' })
  } catch (error) {
    if (job.attemptsMade + 1 >= job.opts.attempts) await Report.updateOne({ _id: report.id }, { status: 'failed', error: 'Could not generate PDF' })
    throw error
  }
}

const workers = [runScan, runReport, inspect].map((processor, index) => {
  const worker = new Worker(['scans', 'reports', 'inspections'][index], processor, { connection: { ...config.redis, maxRetriesPerRequest: null } })
  worker.on('error', (error) => console.error('Worker connection error', error.code || error.name))
  worker.on('failed', (job, error) => console.error(`Job ${job?.id || 'unknown'} failed`, error.name))
  return worker
})

const heartbeat = process.env.WORKER_HEARTBEAT
async function refreshHeartbeat() {
  const { mongo, redis } = await dependencyHealth()
  if (mongo && redis && workers.every((worker) => worker.isRunning())) await writeFile(heartbeat, '')
}
let healthTimer
if (heartbeat) {
  await Promise.all(workers.map((worker) => worker.waitUntilReady()))
  await refreshHeartbeat()
  healthTimer = setInterval(() => refreshHeartbeat().catch((error) => console.error('Worker health check failed', error.message)), 5000)
}

for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, async () => {
  clearInterval(healthTimer)
  await Promise.all([...workers.map((worker) => worker.close()), scanQueue.close(), reportQueue.close(), inspectionQueue.close()])
  await mongoose.disconnect()
})
