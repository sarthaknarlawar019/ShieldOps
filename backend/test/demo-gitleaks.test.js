import assert from 'node:assert/strict'
import test from 'node:test'
import { compareFindings, parseFindings } from '../src/findings.js'
import { counts, progress, scanSummary } from '../src/metrics.js'
import { publicSecretFinding, secretStatus } from '../src/secrets.js'

// Redacted report metadata from Demo. At this revision config.js reads
// process.env.DB_USERNAME and process.env.DB_PASSWORD and the dir report is [].
const revision = '697490f63955ea4e7376c77b2adfe5896c7cd1f3'
const first = 'bee38c0343b633d2c451c340d1980820b565a8ef'
const second = '73844fc3ae7db67a1da9bea7274de52a6989abfc'
const assignment = 'shieldops-credential-assignment'
const evidence = [
  ['393864c973d272634ac47187e82902ead72af28336e50397e1bde54350537721', second, assignment, 4, 10],
  ['651b4d6aa9de9e540967b6e126a61bcbb1c460047299ed13183b2a8eb5235290', first, 'stripe-access-token', 6, 15],
  ['771fb836e4e0ecde9a4462dbde347debc5f26b2080884e5fa85b9f8c4009358f', first, assignment, 5, 6],
  ['5c1429b7aa624584da18511af370ae710756196ab165b35bf0d273908a782ae7', first, assignment, 6, 6],
]
const path = 'secrets/config.js'
const legacy = evidence.map(([fingerprint, commit, rule, line, column]) => ({
  fingerprint, commit, rule, line, column, path, scanner: 'gitleaks', severity: 'HIGH', state: 'unchanged',
}))
const history = legacy.map(row => ({
  File: path, Commit: row.commit, RuleID: row.rule, StartLine: row.line, StartColumn: row.column, exposure: 'history',
}))

test('Demo preserves four legacy identities and review risk across history-only rescans', () => {
  const report = parseFindings('gitleaks', history)
  const upgraded = compareFindings(legacy, report)
  const repeated = compareFindings(upgraded, report)
  for (const rows of [upgraded, repeated]) {
    assert.deepEqual(rows.map(row => row.fingerprint), legacy.map(row => row.fingerprint))
  }
  for (const findings of [upgraded, repeated, compareFindings([], report)]) {
    assert.equal(findings.length, 4)
    for (const [index, row] of findings.entries()) {
      assert.equal(row.commit, legacy[index].commit)
      assert.equal(row.state, 'removed')
      assert.equal(row.exposure, 'history')
      assert.equal(publicSecretFinding(row).removedFromSource, true)
      assert.equal(secretStatus(row, false), 'removed')
    }
    assert.deepEqual(counts(findings), { high: 0, critical: 0, historical: 4 })
    assert.deepEqual(progress(findings, []), { fixed: 0, verified: 0, pending: 0 })
    const summary = scanSummary({
      revision, findings, status: 'completed', inventory: { plan: [{ tool: 'gitleaks', level: 'Required' }] },
      results: [{ tool: 'gitleaks', status: 'FINDINGS', count: 4 }],
    }, 'HIGH', [])
    assert.equal(summary.counts.HIGH, 0)
    assert.equal(summary.exposure.removed, 4)
    assert.equal(summary.readiness, 'BLOCKED')
    assert.ok(summary.reasons.some(reason => reason.includes('Git history only')))
  }
})

test('Demo distinguishes a surviving line from three historical detections even when the line moves', () => {
  const previous = compareFindings(legacy, parseFindings('gitleaks', history))
  const current = { ...history[0], exposure: 'current', originLine: 4, StartLine: 12 }
  for (const rows of [[current, ...history], [...history, current]]) {
    const findings = compareFindings(previous, parseFindings('gitleaks', rows))
    const active = findings.find(row => row.fingerprint === legacy[0].fingerprint)
    assert.equal(active.exposure, 'current')
    assert.equal(active.state, 'reopened')
    assert.equal(active.line, 12)
    assert.deepEqual(counts(findings), { high: 1, critical: 0, historical: 3 })
  }
})
