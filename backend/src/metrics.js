import { assess, historicalSecret, tools, successfulChecks } from './findings.js'
import { Review, Scan } from './models.js'

const successful = ['completed', 'partial']
const order = { createdAt: -1, _id: -1 }
const legacy = ['eslint', 'semgrep', 'trivy', 'gitleaks']

// A later partial scan only replaces the checks that actually succeeded.
export async function currentFindings(ids) {
  const latest = await Scan.aggregate([
    { $match: { repository: { $in: ids }, status: { $in: successful } } },
    { $sort: order },
    { $project: { repository: 1, results: 1 } },
    { $unwind: '$results' },
    { $match: { 'results.status': { $in: successfulChecks }, 'results.tool': { $ne: 'sbom' } } },
    { $group: { _id: { repository: '$repository', tool: '$results.tool' }, scan: { $first: '$_id' } } },
  ])
  const scans = await Scan.find({ repository: { $in: ids }, _id: { $in: latest.map((item) => item.scan) } }).select('findings revision createdAt').lean()
  const byId = new Map(scans.map((scan) => [String(scan._id), scan]))
  const groups = new Map(ids.map((id) => [String(id), []]))
  for (const { _id, scan } of latest) {
    const snapshot = byId.get(String(scan))
    const rows = snapshot?.findings || []
    for (const row of rows) {
      if (row.scanner === _id.tool) groups.get(String(_id.repository)).push({ ...row, scanId: scan, scanStartedAt: snapshot.createdAt, scannedRevision: snapshot.revision })
    }
  }
  return groups
}

export function counts(findings) {
  const { HIGH: high, CRITICAL: critical } = assess(findings.filter(item => !historicalSecret(item)), 'HIGH').counts
  const open = findings.filter(item => historicalSecret(item) && item.state !== 'fixed')
  const historical = open.filter(item => item.exposure === 'history').length
  const prior = open.length - historical
  return { high, critical, ...(historical && { historical }), ...(prior && { prior }) }
}

// Only the latest successful result for the original scanner supplies evidence.
export function remediationState(review, current) {
  if (review.verifiedScan && current?.state === 'fixed') return 'VERIFIED'
  if (review.appliedAt) {
    if (current && current.scanStartedAt > review.appliedAt && current.state !== 'fixed') return 'FAILED VERIFICATION'
    return 'APPLIED'
  }
  if (review.note === 'Verify recorded fix on next rescan' && !review.sourceScan) return 'AWAITING RESCAN'
  return 'APPROVED'
}

export function progress(findings, reviews) {
  const fixed = new Set(findings.filter((item) => item.state === 'fixed').map((item) => item.fingerprint))
  const verified = new Set()
  const observed = new Set(findings.map((item) => item.fingerprint))
  const pending = new Set()
  for (const review of reviews) {
    if (review.action !== 'approve' || !observed.has(review.fingerprint)) continue
    if (review.verifiedScan && fixed.has(review.fingerprint)) {
      verified.add(review.fingerprint)
      pending.delete(review.fingerprint)
    } else pending.add(review.fingerprint)
  }
  for (const id of [...verified, ...pending]) fixed.delete(id)
  return { fixed: fixed.size, verified: verified.size, pending: pending.size }
}

async function recentTrend(repository) {
  const cursor = Scan.find({ repository, status: 'completed', results: { $elemMatch: { status: { $in: successfulChecks }, tool: { $ne: 'sbom' } } } })
    .sort(order).limit(100).select('createdAt repository findings').lean().cursor()
  const points = []
  for await (const scan of cursor) {
    points.push({ id: scan._id, repository: scan.repository, date: scan.createdAt, ...counts(scan.findings) })
  }
  return points.reverse()
}

export async function overview(ids) {
  const repository = { $in: ids }
  const [groups, reviews, scans, trend] = await Promise.all([
    currentFindings(ids), Review.find({ repository, action: 'approve' }).select('repository fingerprint action verifiedScan appliedAt sourceScan note').lean(),
    Scan.countDocuments({ repository }),
    recentTrend(repository),
  ])
  const tracked = []
  const totals = { historical: 0, prior: 0, high: 0, critical: 0, fixed: 0, verified: 0, pending: 0 }
  for (const [id, findings] of groups) {
    const approvals = reviews.filter(item => String(item.repository) === id)
    const byId = new Map(findings.map(item => [item.fingerprint, item]))
    for (const review of approvals) {
      const finding = byId.get(review.fingerprint)
      if (finding) tracked.push({ repository: id, fingerprint: review.fingerprint, scanner: finding.scanner, status: remediationState(review, finding) })
    }
    const values = { ...counts(findings), ...progress(findings, approvals) }
    for (const key of Object.keys(totals)) totals[key] += values[key] || 0
  }
  return { ...totals, tracked, active: totals.high + totals.critical, repositories: ids.length, scans, trend }
}

export function scanSummary(scan, threshold, reviews, current = scan.findings) {
  const plan = scan.inventory?.plan || tools.map((tool) => ({ tool, level: legacy.includes(tool) ? 'Required' : 'Optional' }))
  const blocked = []
  const missing = []
  const finished = successful.includes(scan.status)
  const summary = plan.map(({ tool, level, reason }) => {
    const result = scan.results.find((entry) => entry.tool === tool)
    const observations = scan.findings.filter((item) => item.scanner === tool)
    let status = 'Skipped'
    const active = observations.filter(item => item.state !== 'fixed' && item.exposure !== 'prior')
    const inconsistent = (result?.status === 'FINDINGS' && (!active.length || (result.count !== undefined && result.count !== active.length))) ||
      (result?.status === 'PASSED' && (tool === 'sbom' ? !(result.count > 0) : active.length > 0 || result.count > 0))
    const complete = finished && !inconsistent && successfulChecks.includes(result?.status)
    if (level === 'Disabled' || ['disabled', 'DISABLED'].includes(result?.status)) status = 'DISABLED'
    else if (level === 'Not Applicable') status = 'NOT APPLICABLE'
    else if (inconsistent && finished) status = 'FAILED'
    else if (complete) status = active.length ? 'FINDINGS' : 'PASSED'
    else if (['failed', 'FAILED'].includes(result?.status)) status = 'FAILED'
    else if (['queued', 'running'].includes(scan.status) && scan.tools?.includes(tool)) status = result?.status || 'pending'
    if (level === 'Required') {
      if (complete && assess(observations, threshold, reviews).gate === 'fail') {
        if (tool === 'gitleaks') {
          const scopes = { current: 'Current source', history: 'Git history only', prior: 'Previously committed', unknown: 'Legacy scan with unknown exposure' }
          for (const [key, label] of Object.entries(scopes)) {
            if (assess(observations.filter(row => (row.exposure || 'unknown') === key), threshold, reviews).gate === 'fail') {
              blocked.push(label + ' — unaccepted Gitleaks findings at or above ' + threshold + '. Review credential rotation or record a time-limited risk acceptance.')
            }
          }
        } else blocked.push(tool + ' has open findings at or above ' + threshold)
      } else if (!complete) {
        const reasons = status === 'FAILED' && !result?.unavailable ? blocked : missing
        reasons.push(tool + ' ' + status.toLowerCase() + (result?.error ? ' - ' + result.error : ''))
      }
    }
    if (['image', 'sbom'].includes(tool) && status === 'FAILED') missing.push(tool + ' failed. Selected scan evidence is incomplete.')
    return { tool, level, reason: inconsistent ? 'Scanner result does not match stored evidence' : reason, status }
  })
  if (!plan.some((item) => item.level === 'Required')) missing.push('No required checks apply to this snapshot')
  if (!finished) missing.push('No completed scan results')
  const passed = new Set(summary.filter((item) => ['PASSED', 'FINDINGS'].includes(item.status) && item.level === 'Required').map((item) => item.tool))
  const unresolved = [...current, ...scan.findings.filter(item => item.scanner === 'image')].filter((item) => !['scout', 'sonarqube'].includes(item.scanner) && !passed.has(item.scanner))
  for (const scanner of new Set(unresolved.map((item) => item.scanner))) {
    if (assess(unresolved.filter((item) => item.scanner === scanner), threshold, reviews).gate === 'fail') {
      blocked.push(scanner + ' has unresolved findings at or above ' + threshold)
    }
  }
  const pending = reviews.some((review) => review.action === 'approve' &&
    current.some((item) => item.fingerprint === review.fingerprint && (!review.verifiedScan || item.state !== 'fixed')))
  if (pending) blocked.push('Approved remediation awaits verification by a successful rescan')
  // A previous green scan must not override newer blocking evidence.
  const superseded = current.filter(row => row.scanId && scan._id && String(row.scanId) !== String(scan._id) && passed.has(row.scanner))
  if (assess(superseded, threshold, reviews).gate === 'fail') blocked.push('Current findings exceed the policy threshold. Review the latest scan.')
  const readiness = blocked.length ? 'BLOCKED' : missing.length ? 'INCOMPLETE' : 'READY'
  const reasons = readiness === 'READY'
    ? ['All applicable required checks completed. No unaccepted findings at or above ' + threshold + ' or pending verifications remain.']
    : [...blocked, ...missing]
  const secrets = scan.findings.filter(item => item.scanner === 'gitleaks' && item.state !== 'fixed')
  const exposure = {
    current: secrets.filter(item => item.exposure === 'current').length,
    historical: secrets.filter(item => item.exposure === 'history').length,
    prior: secrets.filter(item => item.exposure === 'prior').length,
    removed: secrets.filter(historicalSecret).length,
    unknown: secrets.filter(item => !item.exposure || item.exposure === 'unknown').length,
  }
  const { counts: sourceCounts } = assess(scan.findings.filter(item => !historicalSecret(item)), threshold)
  return { readiness, canDeploy: readiness === 'READY', reasons, summary, exposure, counts: sourceCounts, gate: blocked.length ? 'fail' : missing.length ? 'incomplete' : 'pass' }
}
