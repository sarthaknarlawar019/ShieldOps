import { z } from 'zod'
import { Review, Scan } from './models.js'
import { historicalSecret, successfulChecks, severities, severityRank } from './findings.js'

const fingerprintPattern = /^[a-f0-9]{64}$/
const secretScanner = 'gitleaks'
const firstSeenProjection = { $project: {
  createdAt: 1,
  findings: { $filter: { input: { $ifNull: ['$findings', []] }, cond: {
    $and: [{ $eq: ['$$this.scanner', secretScanner] }, { $ne: ['$$this.state', 'fixed'] }],
  } } },
} }
const allowedSecretsSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
const statuses = ['open', 'resolved', 'accepted', 'reopened', 'removed']
const sorts = ['severity', 'firstDetected', 'file', 'status']
const pageSize = 25

export const secretReviewNotes = {
  approve: ['Revoke or rotate the credential and remove it from source control'],
  accept: ['Credential is a non-production value', 'Credential is already revoked', 'Rotation is scheduled before expiry'],
}

export function publicSecretFinding(finding) {
  const exposure = finding.state === 'fixed' ? 'resolved' : ['current', 'history', 'prior'].includes(finding.exposure) ? finding.exposure : 'unknown'
  const removedFromSource = exposure !== 'resolved' && historicalSecret(finding)
  const rule = /^[a-z0-9_.-]{1,220}$/i.test(finding.rule) ? finding.rule : 'credential'
  return {
    fingerprint: finding.fingerprint, rule, title: rule, scanner: secretScanner, category: 'secret',
    severity: severities.includes(finding.severity) ? finding.severity : 'HIGH',
    path: finding.path, line: finding.line, endLine: finding.endLine, column: finding.column,
    explanation: 'Anyone with access to this credential may be able to use its permissions.',
    state: removedFromSource ? 'removed' : finding.state, newlyResolved: finding.newlyResolved, commit: /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(finding.commit || '') ? finding.commit : undefined,
    exposure, removedFromSource,
    evidence: ({
      current: 'Present in the scanned source.',
      history: 'Git history only. Absent from the scanned source at this location.',
      prior: 'Previously committed. Not observed in this snapshot or its reachable history. Rotation remains unverified.',
      unknown: 'Legacy scan. Rescan to distinguish current source from Git history.',
      resolved: 'Absent on rescan.',
    })[exposure] + ' Value redacted.',
    remediation: 'Revoke or rotate the credential with its provider. Remove any remaining hardcoded copies and rescan.',
  }
}

export function publicSecretReview(review) {
  const { fingerprint, action, decision, reviewer, expires, verifiedScan, approvedAt, createdAt, updatedAt, note } = review
  return {
    fingerprint, action, decision, reviewer, expires, verifiedScan, approvedAt, createdAt, updatedAt,
    note: action === 'accept' && note === 'Credential is a test value' ? 'Credential is a non-production value' : secretReviewNotes[action]?.includes(note) ? note : 'Recorded review',
  }
}

export function secretStatus(finding, accepted) {
  if (finding.state === 'fixed') return 'resolved'
  if (accepted) return 'accepted'
  if (historicalSecret(finding)) return 'removed'
  return finding.state === 'reopened' ? 'reopened' : 'open'
}

async function firstSeen(scan, fingerprints) {
  if (!fingerprints.length) return new Map()
  const dates = await Scan.aggregate([
    { $match: { repository: scan.repository, createdAt: { $lte: scan.createdAt }, 'findings.fingerprint': { $in: fingerprints } } },
    firstSeenProjection, { $unwind: '$findings' },
    { $match: { 'findings.fingerprint': { $in: fingerprints } } },
    { $group: { _id: '$findings.fingerprint', firstDetected: { $min: '$createdAt' } } },
  ])
  return new Map(dates.map((item) => [item._id, item.firstDetected]))
}

async function loadSecretScan(id, repository) {
  return Scan.findOne({ _id: id, repository, tools: secretScanner }).select('+findings').lean().orFail()
}

export function mountSecrets(api, idPattern) {
  api.get('/secrets', async (req, res) => {
    const { repository } = z.object({ repository: z.string().regex(idPattern).optional() }).parse(req.query)
    const scoped = { repository: repository || res.locals.scope }
    const [scans, covered, total] = await Promise.all([
      Scan.find({ ...scoped, tools: secretScanner }).sort({ createdAt: -1, _id: -1 }).limit(200).lean(),
      Scan.distinct('repository', { ...scoped, status: { $in: ['completed', 'partial'] }, results: { $elemMatch: { tool: secretScanner, status: { $in: successfulChecks } } } }),
      repository ? 1 : res.locals.scope.$in.length,
    ])
    res.json({ scans, coverage: { repositories: total, covered: covered.length } })
  })

  api.get('/secrets/:id', async (req, res) => {
    const filters = z.object({
      exposure: z.enum(['current', 'historical', 'all']).default('all'),
      search: z.string().trim().max(150).default(''),
      severity: z.enum(allowedSecretsSeverities).optional(),
      status: z.enum(statuses).optional(),
      sort: z.enum(sorts).default('severity'),
      page: z.coerce.number().int().min(1).max(10_000).default(1),
    }).parse(req.query)
    const scan = await loadSecretScan(req.params.id, res.locals.scope)
    const result = scan.results.find((entry) => entry.tool === secretScanner)
    const ready = successfulChecks.includes(result?.status) && ['completed', 'partial'].includes(scan.status)
    const summary = { status: scan.status, scannerStatus: result?.status, observations: result?.count, progress: scan.progress, error: ['failed', 'FAILED'].includes(result?.status) ? 'Gitleaks could not complete the scan.' : scan.error }
    if (!ready) return res.json({ ...summary, counts: null, findings: [], page: 1, pages: 1, matches: 0 })

    const findings = scan.findings.filter((finding) => finding.scanner === secretScanner).map(publicSecretFinding)
    const [dates, reviews] = await Promise.all([
      firstSeen(scan, findings.map((finding) => finding.fingerprint)),
      Review.find({ repository: scan.repository, action: 'accept', expires: { $gt: new Date() } }).select('fingerprint').lean(),
    ])
    const accepted = new Set(reviews.map((review) => review.fingerprint))
    const counts = { total: 0, exposure: { current: 0, history: 0, prior: 0, unknown: 0, resolved: 0 }, severity: Object.fromEntries(allowedSecretsSeverities.map((key) => [key, 0])), status: Object.fromEntries(statuses.map((key) => [key, 0])) }
    const search = filters.search.toLowerCase()
    const rows = findings.filter(finding => {
      counts.exposure[finding.exposure]++
      if (filters.exposure === 'current') return finding.exposure === 'current'
      if (filters.exposure === 'historical') return ['history', 'prior'].includes(finding.exposure)
      return true
    }).map((finding) => {
      counts.total++
      const status = secretStatus(finding, accepted.has(finding.fingerprint))
      if (finding.state !== 'fixed' && Object.hasOwn(counts.severity, finding.severity)) counts.severity[finding.severity]++
      counts.status[status]++
      return { ...finding, status, firstDetected: dates.get(finding.fingerprint) || null }
    }).filter((finding) => (!filters.severity || finding.severity === filters.severity) &&
      (!filters.status || finding.status === filters.status) && [finding.rule, finding.path, finding.exposure, finding.state, finding.commit, finding.fingerprint].some((value) => value?.toLowerCase().includes(search)))
    const compare = {
      severity: (a, b) => severityRank(a.severity) - severityRank(b.severity),
      firstDetected: (a, b) => (b.firstDetected?.getTime() || 0) - (a.firstDetected?.getTime() || 0),
      file: (a, b) => (a.path || '').localeCompare(b.path || '') || (a.line || 0) - (b.line || 0),
      status: (a, b) => a.status.localeCompare(b.status),
    }[filters.sort]
    rows.sort((a, b) => compare(a, b) || a.fingerprint.localeCompare(b.fingerprint))
    const pages = Math.max(1, Math.ceil(rows.length / pageSize))
    const page = Math.min(pages, filters.page)
    res.json({ ...summary, counts, findings: rows.slice((page - 1) * pageSize, page * pageSize), matches: rows.length, page, pages })
  })

  api.get('/secrets/:id/:fingerprint', async (req, res) => {
    if (!fingerprintPattern.test(req.params.fingerprint)) return res.status(400).json({ error: 'Invalid finding identifier' })
    const scan = await loadSecretScan(req.params.id, res.locals.scope)
    const finding = scan.findings.find((item) => item.scanner === secretScanner && item.fingerprint === req.params.fingerprint)
    if (!finding) return res.status(404).json({ error: 'Gitleaks finding not found' })
    const [history, reviews] = await Promise.all([
      Scan.aggregate([
        { $match: { repository: scan.repository, 'findings.fingerprint': finding.fingerprint } },
        { $sort: { createdAt: -1 } },
        { $project: {
          createdAt: 1,
          event: { $first: { $filter: { input: '$findings', cond: {
            $and: [{ $eq: ['$$this.fingerprint', finding.fingerprint] }, { $eq: ['$$this.scanner', secretScanner] }],
          } } } },
        } },
        { $project: { createdAt: 1, state: '$event.state', exposure: '$event.exposure' } },
        { $match: { state: { $in: ['new', 'reopened', 'fixed', 'unchanged', 'removed'] } } },
      ]),
      Review.find({ repository: scan.repository, fingerprint: finding.fingerprint }).lean(),
    ])
    const transitions = history.reverse().filter((entry, index, events) => entry.exposure !== events[index - 1]?.exposure || (entry.state !== 'unchanged' && entry.state !== events[index - 1]?.state)).slice(-50)
    res.json({ finding: publicSecretFinding(finding), history: transitions, reviews: reviews.map(publicSecretReview) })
  })
}
