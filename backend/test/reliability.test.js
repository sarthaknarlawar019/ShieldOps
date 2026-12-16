import assert from 'node:assert/strict'
import { test } from 'node:test'
import { execFileSync } from 'node:child_process'
import { mkdtemp, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gitChanges, parseLeakReport, parseSbom, run } from '../src/scanners.js'
import { compareFindings, parseFindings } from '../src/findings.js'
import { progress, scanSummary } from '../src/metrics.js'

test('clean history counts stay zero while verification separately controls progress and deployment', () => {
  const row = { fingerprint: 'one', scanner: 'gitleaks', commit: 'a'.repeat(40), severity: 'HIGH', exposure: 'history', state: 'removed' }
  const review = { action: 'approve', fingerprint: row.fingerprint }
  const scan = { status: 'completed', inventory: { plan: [{ tool: 'gitleaks', level: 'Required' }] },
    results: [{ tool: 'gitleaks', status: 'PASSED', count: 0 }], findings: compareFindings([row], []) }
  const before = scanSummary(scan, 'HIGH', [review])
  assert.equal(before.exposure.prior, 1)
  assert.equal(before.exposure.historical, 0)
  assert.equal(before.canDeploy, false)
  assert.deepEqual(progress(scan.findings, [review]), { verified: 0, pending: 1, fixed: 0 })
  review.verifiedScan = 'verified'
  scan.findings = compareFindings([{ ...row, state: 'fixed', exposure: 'resolved' }], [])
  const after = scanSummary(scan, 'HIGH', [review])
  assert.equal(after.exposure.current + after.exposure.historical + after.exposure.prior, 0)
  assert.equal(after.canDeploy, true)
  assert.deepEqual(progress(scan.findings, [review]), { verified: 1, pending: 0, fixed: 0 })
  assert.equal(progress(compareFindings(scan.findings, [row]), [review]).verified, 0)
})

test('Gitleaks accepts only complete reports and consistent exit codes', () => {
  assert.deepEqual(parseLeakReport('[]', 0), [])
  for (const [text, code] of [['', 0], ['{', 0], ['null', 0], ['{}', 0], ['[]', 23], ['[{}]', 0], ['[]', 2]]) {
    assert.throws(() => parseLeakReport(text, code), /Invalid Gitleaks/)
  }
  assert.throws(() => parseFindings('gitleaks', parseLeakReport('[{}]', 23)))
  for (const report of [{}, { SchemaVersion: 2 }, { SchemaVersion: 2, Results: [{}] }]) {
    assert.throws(() => parseFindings('trivy', report))
  }
  assert.throws(() => parseFindings('semgrep', { results: [], errors: [{}] }))
  assert.throws(() => parseFindings('eslint', [{ filePath: 'app.ts', messages: [{ fatal: true }] }]))
})

test('missing executable, timeout and unexpected exit reject without returning scanner output', async () => {
  const signal = new AbortController().signal
  await assert.rejects(run('shieldops-no-such-scanner', [], process.cwd(), signal), /is unavailable/)
  await assert.rejects(run(process.execPath, ['-e', 'setInterval(()=>{},1000)'], process.cwd(), signal, [0], { timeout: 100 }), /timed out/)
  await assert.rejects(run(process.execPath, ['-e', 'console.error("dummy-value");process.exit(9)'], process.cwd(), signal), error =>
    error.message.endsWith('failed') && !error.message.includes('dummy-value'))
})

test('invalid CycloneDX artifacts cannot be published', () => {
  const base = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 }
  for (const data of [null, {}, base, { ...base, components: [] }, { ...base, components: [{}] }, { ...base, components: [], dependencies: [null] }]) {
    assert.throws(() => parseSbom(JSON.stringify(data)))
  }
})

test('observations remain distinct from readiness and carry-forward fixes', () => {
  const findings = parseFindings('trivy', { SchemaVersion: 2, Results: [{ Target: 'package-lock.json', Vulnerabilities: [{
    PkgName: 'fixture', InstalledVersion: '1', FixedVersion: '2', VulnerabilityID: 'fixture-id', Severity: 'LOW',
  }] }] })
  assert.equal(findings[0].fixedVersion, '2')
  const scan = { results: [{ tool: 'trivy', status: 'FINDINGS' }], findings, status: 'completed',
    inventory: { plan: [{ tool: 'trivy', level: 'Required' }] } }
  const summary = scanSummary(scan, 'HIGH', [])
  assert.equal(summary.readiness, 'READY')
  assert.equal(summary.summary[0].status, 'FINDINGS')
  const fixed = compareFindings(findings, [])
  assert.equal(fixed[0].newlyResolved, true)
  assert.equal(compareFindings(fixed, [])[0].newlyResolved, false)
})

test('Git comparisons follow ancestry, detect renames and separate tree changes from empty commits', async t => {
  const cwd = await mkdtemp(join(tmpdir(), 'shieldops-git-'))
  t.after(() => rm(cwd, { recursive: true, force: true }))
  const git = (...args) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=fixture@example.invalid',
    '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { cwd, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  const commit = () => {
    git('add', '.')
    git('commit', '--allow-empty', '-qm', 'fixture')
    return git('rev-parse', 'HEAD')
  }
  const changes = revision => gitChanges(cwd, git('rev-parse', 'HEAD'), { revision }, new AbortController().signal)
  for (const name of ['old name', 'remove', 'edit']) await writeFile(join(cwd, name), name)
  const first = commit()
  assert.equal((await changes()).relation, 'initial')
  assert.equal((await changes(first)).relation, 'unchanged')
  commit()
  assert.equal((await changes(first)).sourceChanged, false)
  await rename(join(cwd, 'old name'), join(cwd, 'new name'))
  await rm(join(cwd, 'remove'))
  await writeFile(join(cwd, 'edit'), 'changed')
  await writeFile(join(cwd, 'add'), 'new')
  const latest = commit()
  const result = await changes(first)
  assert.equal(result.ahead, 2)
  assert.equal(result.sourceChanged, true)
  assert.deepEqual(result.files.map(row => row.status).sort(), ['added', 'deleted', 'modified', 'renamed'])
  git('checkout', '-q', '-b', 'other', first)
  assert.equal((await changes(latest)).relation, 'older')
  await writeFile(join(cwd, 'edit'), 'other')
  commit()
  assert.equal((await changes(latest)).relation, 'diverged')
  assert.equal((await changes('a'.repeat(40))).relation, 'unknown')
})

test('history at the same location stays distinct from a replacement and cannot be verified on rollback', () => {
  const leak = { File: 'config.js', RuleID: 'credential', StartLine: 1, StartColumn: 5 }
  const history = { ...leak, Commit: 'a'.repeat(40), exposure: 'history' }
  const current = { ...leak, Commit: 'b'.repeat(40), exposure: 'current' }
  const rows = parseFindings('gitleaks', [current, history, history])
  assert.equal(rows.length, 2)
  const [prior] = compareFindings([rows[1]], [])
  assert.equal(prior.exposure, 'prior')
  assert.equal(prior.state, 'removed')
  const scan = { inventory: { plan: [{ tool: 'gitleaks', level: 'Required' }] }, status: 'completed',
    results: [{ tool: 'gitleaks', status: 'FINDINGS' }], findings: rows }
  const reviews = rows.map(row => ({ action: 'accept', fingerprint: row.fingerprint, expires: new Date(Date.now() + 60000) }))
  assert.equal(scanSummary(scan, 'HIGH', []).reasons.length, 2)
  assert.equal(scanSummary(scan, 'HIGH', reviews).readiness, 'READY')
  assert.equal(scanSummary(scan, 'HIGH', [...reviews, { action: 'approve', fingerprint: rows[1].fingerprint }]).readiness, 'BLOCKED')
})

test('scanner cancellation stops a running child', async () => {
  const controller = new AbortController()
  const result = run(process.execPath, ['-e', 'setInterval(()=>{},1000)'], process.cwd(), controller.signal)
  setTimeout(() => controller.abort(), 100)
  await assert.rejects(result, /canceled/)
})

test('missing evidence cannot produce a passing scanner or readiness result', () => {
  const scan = { status: 'completed', findings: [], inventory: { plan: [{ tool: 'gitleaks', level: 'Required' }] } }
  for (const status of ['PASSED', 'FINDINGS']) {
    const assessment = scanSummary({ ...scan, results: [{ tool: 'gitleaks', status, count: 1 }] }, 'HIGH', [])
    assert.equal(assessment.summary[0].status, 'FAILED')
    assert.equal(assessment.readiness, 'BLOCKED')
  }
  const plan = [...scan.inventory.plan, { tool: 'sbom', level: 'Recommended' }]
  const results = [{ tool: 'gitleaks', status: 'PASSED', count: 0 }, { tool: 'sbom', status: 'FAILED' }]
  assert.equal(scanSummary({ ...scan, status: 'partial', inventory: { plan }, results }, 'HIGH', []).readiness, 'INCOMPLETE')
})

test('moving an unchanged line preserves its review identity without saving its text', () => {
  const lint = line => parseFindings('eslint', [{ filePath: 'index.js',
    source: '\n'.repeat(line - 1) + 'debugger; // synthetic-only',
    messages: [{ ruleId: 'no-debugger', severity: 2, line, column: 1 }],
  }])
  const previous = lint(1)
  const updated = compareFindings(previous, lint(5))
  assert.equal(updated.length, 1)
  assert.equal(updated[0].line, 5)
  assert.equal(updated[0].fingerprint, previous[0].fingerprint)
  assert.equal(updated[0].state, 'unchanged')
  assert.doesNotMatch(JSON.stringify(updated), /synthetic-only/)
})
