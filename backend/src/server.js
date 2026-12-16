import { mountCleanup } from './cleanup.js'
import { posture } from './posture.js'
import { mountAssistant } from './assistant.js'
import { rateLimit } from 'express-rate-limit'
import { analyze, issues, modelFailure } from './intelligence.js'
import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import express from 'express'
import helmet from 'helmet'
import { z } from 'zod'
import { mountAuth } from './auth.js'
import { config, connectDatabase } from './config.js'
import { assess, describeImageOverlap, severities, tools } from './findings.js'
import { overview, scanSummary, currentFindings, counts, remediationState, progress } from './metrics.js'
import { initializeRepositories, Report, Repository, Review, Scan, User } from './models.js'
import { dependencyHealth, inspectRepository, jobOptions, reportQueue, scanQueue } from './queue.js'
import { reportFormats } from './report.js'
import { canDeleteRepository, removeRepository, withRepositoryWrite } from './repositories.js'
import { mountSecrets, publicSecretFinding, publicSecretReview, secretReviewNotes } from './secrets.js'
import { optionalScannerOptions } from './optional-scanners.js'
import { branchFor, sourceFor } from './sources.js'
import { inspectionFailure } from './snapshot-errors.js'

const app = express()
const api = express.Router()
const text = (max) => z.string().trim().min(1).max(max)
const idPattern = /^[a-f0-9]{24}$/i
const fingerprintPattern = /^[a-f0-9]{64}$/

app.disable('x-powered-by')
app.use(helmet({ strictTransportSecurity: config.secureCookies, contentSecurityPolicy: { directives: { upgradeInsecureRequests: config.secureCookies ? [] : null } } }))
app.use('/api', api)
api.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next() })
api.use(express.json({ limit: '64kb' }))
api.use((req, res, next) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && (!req.is('application/json') || req.get('Sec-Fetch-Site') === 'cross-site')) {
    return res.status(415).json({ error: 'Use a same-site JSON request' })
  }
  next()
})
api.param('id', (_req, res, next, value) => idPattern.test(value) ? next() : res.status(400).json({ error: 'Invalid identifier' }))
api.param('fingerprint', (_req, res, next, value) => fingerprintPattern.test(value) ? next() : res.status(400).json({ error: 'Invalid finding identifier' }))

api.get('/health', async (_req, res) => {
  const { mongo, redis } = await dependencyHealth()
  const healthy = mongo && redis
  res.status(healthy ? 200 : 503).json({ status: healthy ? 'ok' : 'unavailable', mongo, redis })
})
mountAuth(api)
// Derive all child-resource filters from the authenticated principal.
api.use(async (req, res, next) => {
  const { repository } = z.object({ repository: z.string().regex(idPattern).optional() }).parse(req.query)
  res.locals.ownership = { ownerId: String(res.locals.account), owner: res.locals.email }
  const ids = await Repository.distinct('_id', { ...res.locals.ownership, ...(repository && { _id: repository }) })
  if (repository && !ids.length) return res.status(404).json({ error: 'Repository not found' })
  res.locals.scope = { $in: ids }
  next()
})
mountSecrets(api, idPattern)
mountCleanup(api)
api.get('/scanners/optional', async (req, res) => {
  const { source } = z.object({ source: text(220).optional() }).parse(req.query)
  if (source) await Repository.findOne({ source, ...res.locals.ownership }).orFail()
  res.json(optionalScannerOptions(process.env, source))
})

api.get('/overview', async (req, res) => {
  res.json(await overview(res.locals.scope.$in))
})

api.get('/repositories/:id/inspection', async (req, res) => {
  const repository = await Repository.findOne({ _id: req.params.id, ...res.locals.ownership, deletingAt: null }).orFail()
  try {
    res.json(await inspectRepository(repository.id, res.locals.ownership))
  } catch (error) {
    res.status(503).json({ error: inspectionFailure(error.message) })
  }
})

api.get('/repositories', async (_req, res) => {
  const repositories = await Repository.find({ ...res.locals.ownership }).select('+owner').sort({ name: 1 }).lean()
  res.json(repositories.map(({ owner, ...repository }) => ({ ...repository, canDelete: canDeleteRepository({ owner }, res.locals) })))
})
api.post('/repositories', async (req, res) => {
  const input = z.object({ name: text(100), kind: z.enum(['github', 'local']), source: text(220), branch: z.string().trim().max(100).optional() }).parse(req.body)
  try {
    input.source = sourceFor(input.kind, input.source)
    input.branch = branchFor(input.branch)
  } catch (error) { return res.status(400).json({ error: error.message }) }
  const repository = await Repository.create({ ...input, ...res.locals.ownership, localAccount: input.kind === 'local' ? res.locals.account : undefined })
  const created = repository.toObject()
  delete created.owner
  delete created.ownerId
  delete created.localAccount
  res.status(201).json({ ...created, canDelete: true })
})
api.delete('/repositories/:id', async (req, res) => {
  const { confirmation } = z.object({ confirmation: z.string().max(100) }).parse(req.body)
  const { status, ...result } = await withRepositoryWrite(req.params.id, () => removeRepository(req.params.id, res.locals, confirmation))
  res.status(status).json(result)
})
api.patch('/repositories/:id/policy', async (req, res) => {
  const { threshold } = z.object({ threshold: z.enum(severities.slice(0, 4)) }).parse(req.body)
  const repository = await Repository.findOneAndUpdate({ _id: req.params.id, ...res.locals.ownership, deletingAt: null }, { threshold }, { returnDocument: 'after' })
  if (!repository) return res.status(404).json({ error: 'Repository is unavailable or pending deletion' })
  res.json(repository)
})

const finished = ['completed', 'partial', 'failed', 'canceled']

api.get('/scans', async (req, res) => {
  const scans = []
  const cursor = Scan.find({ repository: res.locals.scope }).sort({ createdAt: -1, _id: -1 }).limit(100).select('+findings').lean().cursor()
  for await (const { findings, ...scan } of cursor) {
    if (['completed', 'partial'].includes(scan.status)) scan.counts = counts(findings)
    scans.push(scan)
  }
  res.json(scans)
})

api.post('/scans', async (req, res) => {
  const input = z.object({ repository: z.string().regex(idPattern), tools: z.array(z.enum(tools)).min(1).max(tools.length) }).parse(req.body)
  return withRepositoryWrite(input.repository, async () => {
    const repository = await Repository.findOne({ _id: input.repository, ...res.locals.ownership }).orFail()
    if (repository.deletingAt) return res.status(409).json({ error: 'Repository is pending deletion' })
    const available = optionalScannerOptions(process.env, repository.source)
    if (input.tools.some((tool) => available[tool] === false)) {
      return res.status(400).json({ error: 'A selected scanner is disabled for this repository. Refresh Scan center and check the selection.' })
    }
    if (input.tools.some((tool) => ['image', 'scout', 'sonarqube'].includes(tool))) {
      let inspection
      try { inspection = await inspectRepository(repository.id, res.locals.ownership) }
      catch { return res.status(503).json({ error: 'Could not inspect the scanner inputs. Check the worker and source.' }) }
      if (input.tools.some((tool) => inspection.plan.find((item) => item.tool === tool)?.level === 'Disabled')) {
        return res.status(400).json({ error: 'Check optional scanner credentials and repository configuration.' })
      }
    }
    const scan = await Scan.create({ ...input, tools: [...new Set(input.tools)], status: 'queued', progress: 0 })
    try {
      await scanQueue.add('scan', { id: scan.id, ...res.locals.ownership }, { ...jobOptions, jobId: scan.id, attempts: 2, backoff: { type: 'fixed', delay: 3000 } })
    } catch {
      await Scan.updateOne({ _id: scan.id, status: 'queued' }, { status: 'failed', error: 'Scan queue is unavailable' })
      return res.status(503).json({ error: 'Scan queue is unavailable' })
    }
    res.status(202).json(scan)
  })
})

api.post('/scans/:id/cancel', async (req, res) => {
  const scan = await Scan.findOneAndUpdate({ _id: req.params.id, repository: res.locals.scope, status: { $in: ['queued', 'running'] } }, { status: 'canceled' }, { returnDocument: 'after' })
  if (!scan) return res.status(404).json({ error: 'Only active scans can be canceled' })
  res.json(scan)
})

function reviewData(observations, reviews, threshold, current = observations) {
  const latest = new Map(current.map(finding => [finding.fingerprint, finding]))
  const findingsById = new Map(observations.map((finding) => [finding.fingerprint, finding]))
  const relevant = reviews.filter((review) => findingsById.has(review.fingerprint))
    .map((review) => findingsById.get(review.fingerprint).scanner === 'gitleaks' ? publicSecretReview(review) : review)
    .map(review => {
      if (review.action !== 'approve') return review
      const item = latest.get(review.fingerprint)
      return { ...review, status: remediationState(review, item), evidenceScan: item?.scanId, currentState: item?.state }
    })
  const groups = issues(observations, threshold)
  const findings = observations.map(({ sourceKey: _sourceKey, imports: _imports, ...finding }) => finding.scanner === 'gitleaks' ? { ...publicSecretFinding(finding), scanId: finding.scanId, scannedRevision: finding.scannedRevision } : finding)
  return { issues: groups, aiEnabled: Boolean(process.env.AI_ENDPOINT && process.env.AI_MODEL), findings: describeImageOverlap(findings), reviews: relevant }
}

api.get('/repositories/:id/findings', async (req, res) => {
  const repository = await Repository.findOne({ _id: req.params.id, ...res.locals.ownership }).lean().orFail()
  const [groups, reviews] = await Promise.all([currentFindings([repository._id]), Review.find({ repository: repository._id }).lean()])
  res.json({ repository, ...reviewData(groups.get(String(repository._id)), reviews, repository.threshold) })
})

api.get('/scans/:id', async (req, res) => {
  const scan = await Scan.findOne({ _id: req.params.id, repository: res.locals.scope }).select('+findings').lean().orFail()
  const [repository, reviews] = await Promise.all([Repository.findOne({ _id: scan.repository, ...res.locals.ownership }).lean().orFail(), Review.find({ repository: scan.repository }).lean()])
  const current = (await currentFindings([scan.repository])).get(String(scan.repository))
  const assessment = { ...assess(scan.findings, repository.threshold), ...scanSummary(scan, repository.threshold, reviews, current),
    remediation: progress(current, reviews) }
  const localReport = scan.posture || (['completed','partial','failed'].includes(scan.status)
    ? { ...posture(scan, repository.threshold, reviews, current), reconstructed: true } : undefined)
  res.json({ ...scan, posture: localReport, ...reviewData(scan.findings, reviews, repository.threshold, current), repository, assessment })
})

api.get('/scans/:id/sbom', async (req, res) => {
  const scan = await Scan.findOne({ _id: req.params.id, repository: res.locals.scope }).select('+sbom').lean().orFail()
  if (!scan.sbom) return res.status(404).json({ error: 'No SBOM was generated for this scan' })
  res.json(scan.sbom)
})

const modelLimit = rateLimit({
  windowMs: 60000, limit: 8, keyGenerator: (_req, res) => String(res.locals.account),
  message: { error: 'AI request limit reached. Try again in a minute.' },
})
mountAssistant(api, modelLimit)
api.post('/scans/:id/findings/:fingerprint/analysis', modelLimit, async (req, res) => {
  if (!process.env.AI_ENDPOINT || !process.env.AI_MODEL) return res.status(503).json({ error: 'AI is disabled.' })
  const { code } = z.object({ code: z.string().max(6000) }).strict().parse(req.body)
  const scan = await Scan.findOne({ _id: req.params.id, repository: res.locals.scope, status: { $in: ['completed', 'partial'] } }).select('+findings').lean().orFail()
  const finding = scan.findings.find(f => f.fingerprint === req.params.fingerprint)
  if (!finding || finding.scanner === 'gitleaks' || finding.category === 'secret' || finding.state === 'fixed') {
    return res.status(400).json({ error: 'Select an open non-secret finding.' })
  }
  const repository = await Repository.findOne({ _id: scan.repository, ...res.locals.ownership }).lean().orFail()
  try {
    res.set('Cache-Control', 'no-store').json(await analyze(finding, scan.inventory, repository.threshold, code))
  } catch (error) { modelFailure(res, error) }
})

api.put('/scans/:id/findings/:fingerprint/review', async (req, res) => {
  const input = z.discriminatedUnion('action', [
    z.object({ action: z.literal('verify') }),
    z.object({ action: z.literal('triage'), decision: z.enum(['open', 'closed']) }),
    z.object({ action: z.literal('accept'), note: text(2000), expires: z.iso.datetime() }),
    z.object({ action: z.enum(['prepare', 'applied']), version: z.iso.datetime() }),
    z.object({ action: z.enum(['approve', 'reject']), note: text(2000), original: z.string().max(6000), proposed: z.string().max(6000) }),
  ]).parse(req.body)
  if (input.action === 'accept' && Date.parse(input.expires) <= Date.now()) return res.status(400).json({ error: 'Choose a future expiration date' })
  const { repository } = await Scan.findOne({ _id: req.params.id, repository: res.locals.scope }).select('repository').lean().orFail()
  return withRepositoryWrite(repository, async () => {
    const scan = await Scan.findOne({ _id: req.params.id, repository: res.locals.scope }).select('+findings').lean().orFail()
    if (!await Repository.exists({ _id: repository, ...res.locals.ownership, deletingAt: null })) return res.status(409).json({ error: 'Repository is pending deletion' })
    const finding = scan.findings.find((item) => item.fingerprint === req.params.fingerprint && (['triage', 'applied'].includes(input.action) || (input.action === 'verify') === (item.state === 'fixed')))
    if (!finding) return res.status(404).json({ error: 'Active finding not found' })
    if (input.action === 'verify') {
      const latest = (await currentFindings([repository])).get(String(repository))
      if (!latest.some((item) => item.fingerprint === finding.fingerprint && item.state === 'fixed')) {
        return res.status(409).json({ error: 'The current finding is no longer fixed' })
      }
      const filter = { repository, fingerprint: finding.fingerprint, action: 'approve' }
      const review = await Review.findOneAndUpdate(filter, {
        $setOnInsert: { reviewer: res.locals.email, note: 'Verify recorded fix on next rescan' },
      }, { upsert: true, returnDocument: 'after' })
      return res.json(finding.scanner === 'gitleaks' ? publicSecretReview(review) : review)
    }
    if (['reject', 'prepare', 'applied'].includes(input.action) && (finding.scanner === 'gitleaks' || finding.category === 'secret')) {
      return res.status(400).json({ error: 'Credential findings do not support code patches.' })
    }
    if (input.action !== 'triage' && finding.scanner === 'gitleaks' && !secretReviewNotes[input.action].includes(input.note)) {
      return res.status(400).json({ error: 'Choose one of the predefined secret remediation or risk reasons' })
    }
    if (input.action === 'approve' && finding.category === 'secret' && (input.original || input.proposed)) return res.status(400).json({ error: 'Secret findings cannot store code snippets' })
    if (input.action === 'approve' && finding.category !== 'secret' && input.original === input.proposed) return res.status(400).json({ error: 'Proposed code must differ' })
    if (!['triage','applied'].includes(input.action)) {
      const latest = (await currentFindings([repository])).get(String(repository))
      if (!latest.some((item) => item.fingerprint === finding.fingerprint && item.state !== 'fixed')) {
        return res.status(409).json({ error: 'This finding has already been resolved. Review the current results.' })
      }
    }
    const identity = { repository: scan.repository, fingerprint: finding.fingerprint }
    if (['prepare', 'applied'].includes(input.action)) {
      const filter = { ...identity, action: 'approve', $or: [{ sourceScan: scan._id }, { sourceScan: null }], updatedAt: new Date(input.version), appliedAt: null, verifiedScan: null }
      const approval = input.action === 'prepare'
        ? await Review.findOne(filter).lean()
        : await Review.findOneAndUpdate(filter, { $set: { appliedAt: new Date(), sourceScan: scan._id } }, { returnDocument: 'after' })
      if (!approval) return res.status(409).json({ error: 'Approval changed or is no longer available. Refresh the review.' })
      return res.set('Cache-Control', 'no-store').json(approval)
    }
    const patch = ['approve', 'reject'].includes(input.action)
    const review = await Review.findOneAndUpdate({ ...identity, action: patch ? { $in: ['approve', 'reject'] } : input.action }, {
      $set: { ...input, reviewer: res.locals.email, sourceScan: scan._id, ...(input.action === 'approve' && { approvedAt: new Date() }) }, $unset: { verifiedScan: 1, appliedAt: 1 },
    }, { upsert: true, returnDocument: 'after' })
    res.json(finding.scanner === 'gitleaks' ? publicSecretReview(review) : review)
  })
})

api.get('/reports', async (_req, res) => res.json(await Report.find({ scan: { $in: await Scan.distinct('_id', { repository: res.locals.scope }) } }).sort({ createdAt: -1 }).limit(100).lean()))
api.post('/reports', async (req, res) => {
  const input = z.object({ scan: z.string().regex(idPattern), format: z.enum(reportFormats) }).parse(req.body)
  const { repository } = await Scan.findOne({ _id: input.scan, repository: res.locals.scope }).select('repository').lean().orFail()
  return withRepositoryWrite(repository, async () => {
    const scan = await Scan.findOne({ _id: input.scan, repository: res.locals.scope }).orFail()
    if (!await Repository.exists({ _id: repository, ...res.locals.ownership, deletingAt: null })) return res.status(409).json({ error: 'Repository is pending deletion' })
    if (!finished.includes(scan.status) || scan.status === 'canceled') return res.status(409).json({ error: 'Choose a finished scan with results' })
    const report = await Report.create({ ...input, status: 'queued' })
    try {
      await reportQueue.add('report', { id: report.id, ...res.locals.ownership }, { ...jobOptions, jobId: report.id, attempts: 2 })
    } catch {
      await Report.updateOne({ _id: report.id, status: 'queued' }, { status: 'failed', error: 'Report queue is unavailable' })
      return res.status(503).json({ error: 'Report queue is unavailable' })
    }
    res.status(202).json(report)
  })
})
api.get('/reports/:id/pdf', async (req, res) => {
  const report = await Report.findOne({ _id: req.params.id, scan: { $in: await Scan.distinct('_id', { repository: res.locals.scope }) }, status: 'completed' }).select('+pdf').orFail()
  res.attachment(`shieldops-${report.format}-${report.id}.pdf`).type('application/pdf').send(report.pdf)
})

api.use((_req, res) => res.status(404).json({ error: 'API route not found' }))
const dist = fileURLToPath(new URL('../../frontend/dist', import.meta.url))
if (existsSync(dist)) {
  app.use(express.static(dist))
  app.get('/{*path}', (_req, res) => res.sendFile('index.html', { root: dist }))
}
app.use((error, _req, res, _next) => {
  if (error instanceof z.ZodError) return res.status(400).json({ error: error.issues.map((issue) => `${issue.path.join('.') || 'request'}: ${issue.message}`).join('. ') })
  if (error.code === 11000) return res.status(409).json({ error: 'This record already exists' })
  if (error.name === 'DocumentNotFoundError') return res.status(404).json({ error: 'Record not found' })
  if (error.status === 413 || error.status === 400) return res.status(error.status).json({ error: 'Invalid or oversized request' })
  console.error(error.name, error.code || '')
  res.status(500).json({ error: 'An internal error occurred' })
})

await connectDatabase()
await Promise.all([initializeRepositories(), Review.init(), User.init()])

app.listen(config.port, config.host, () => console.log(`ShieldOps API listening on http://${config.host}:${config.port}`))
