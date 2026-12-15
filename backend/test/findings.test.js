import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assess, compareFindings, describeImageOverlap, hasGateCoverage, parseFindings } from '../src/findings.js'
import { sourceFor } from '../src/sources.js'
import { renderReport } from '../src/report.js'
import { optionalScannerOptions } from '../src/optional-scanners.js'

test('restricts optional scanners by feature flag and exact SonarQube source', () => {
  const env = { SONAR_ENABLED: 'true', SONAR_REPOSITORY: 'team/app', SCOUT_ENABLED: 'true' }
  assert.deepEqual(optionalScannerOptions({}, 'team/app'), { scout: false, sonarqube: false })
  assert.deepEqual(optionalScannerOptions(env, 'team/app'), { scout: true, sonarqube: true })
  assert.deepEqual(optionalScannerOptions(env, 'team/app2'), { scout: true, sonarqube: false })
  assert.equal(optionalScannerOptions({ SONAR_ENABLED: 'true' }, 'team/app').sonarqube, false)
})

test('normalizes a secret observation without persisting matched material', () => {
  const leaks = [{ RuleID: 'test-rule', File: 'src\\index.js', StartLine: 7, Secret: 'private-test-value', Match: 'private-test-value' }]
  const [finding] = parseFindings('gitleaks', [...leaks, ...leaks])
  assert.equal(parseFindings('gitleaks', [...leaks, ...leaks]).length, 1)
  assert.equal(finding.path, 'src/index.js')
  assert.equal(finding.line, 7)
  assert.doesNotMatch(JSON.stringify(finding), /private-test-value/)
})

test('retains a fixed fingerprint and reopens it when redetected', () => {
  const [finding] = parseFindings('eslint', [{ filePath: 'src/app.js', messages: [{ ruleId: 'no-debugger', severity: 2, line: 1 }] }])
  const baseline = compareFindings([], [finding])
  assert.equal(baseline[0].state, 'new')
  const resolved = compareFindings(baseline, [])
  assert.equal(resolved[0].state, 'fixed')
  assert.equal(compareFindings(resolved, [finding])[0].state, 'reopened')
})

test('fails a severity gate and respects only unexpired risk acceptances', () => {
  const finding = { fingerprint: 'test', severity: 'HIGH', score: 8.1 }
  assert.equal(assess([finding], 'HIGH').gate, 'fail')
  assert.equal(assess([finding], 'HIGH').maximumCvss, 8.1)
  assert.equal(assess([finding], 'HIGH', [{ fingerprint: 'test', action: 'accept', expires: new Date(Date.now() + 60_000) }]).gate, 'pass')
  assert.equal(assess([], 'HIGH', [], false).gate, 'incomplete')
  assert.equal(hasGateCoverage({ status: 'completed', results: [{ tool: 'eslint', status: 'completed' }] }), false)
})

test('accepts allowlisted source forms and rejects URLs and paths outside their scope', () => {
  assert.equal(sourceFor('github', 'https://github.com/Example/Repository.git'), 'example/repository')
  assert.equal(sourceFor('local', 'internal-app'), 'internal-app')
  for (const path of ['../app', 'C:\\app', 'aux.txt', 'sub/app']) assert.throws(() => sourceFor('local', path))
  for (const url of ['https://localhost/example/app', 'https://github.com/example/app?format=zip', 'https://github.com@example.org/example/app']) assert.throws(() => sourceFor('github', url))
})

test('renders supported report formats into PDF documents', async () => {
  const scan = { _id: 'abc', createdAt: new Date(), status: 'completed', findings: [], results: [] }
  for (const format of ['executive', 'technical', 'compliance']) {
    const pdf = await renderReport({ scan, repository: { name: 'Example', source: 'example', threshold: 'HIGH' }, reviews: [], format })
    assert.equal(pdf.subarray(0, 5).toString(), '%PDF-')
  }
})

test('normalizes Scout SARIF and correlates matching Trivy image findings', () => {
  const rule = 'CVE-2025-12345'
  const [scout] = parseFindings('scout', {
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'docker scout', rules: [{
        id: rule, properties: { purls: ['pkg:apk/alpine/example@1.2.0-r0'], cvssV3_severity: 'HIGH', fixed_version: '1.2.1-r0' },
      }] } },
      results: [{ ruleId: rule, ruleIndex: 0 }],
    }],
  })
  const [trivy] = parseFindings('image', {
    SchemaVersion: 2,
    Results: [{ Vulnerabilities: [{ VulnerabilityID: rule, PkgName: 'example', InstalledVersion: '1.2.0-r0', Severity: 'MEDIUM', PkgIdentifier: { PURL: 'pkg:apk/alpine/example@1.2.0-r0' } }] }],
  })
  assert.equal(scout.fixedVersion, '1.2.1-r0')
  assert.equal(scout.installedVersion, '1.2.0-r0')
  assert.deepEqual(describeImageOverlap([scout, trivy]).map((item) => item.alsoReportedBy), [['image'], ['scout']])
  assert.equal(assess([scout, trivy], 'HIGH').counts.HIGH, 1)
  assert.equal(assess([scout, trivy], 'HIGH').counts.MEDIUM, 0)
  assert.throws(() => parseFindings('scout', { version: '2.1.0', runs: [] }), /Invalid Docker Scout/)
})

test('normalizes SonarQube issues and isolates core coverage from optional failures', () => {
  const [security, quality] = parseFindings('sonarqube', {
    project: 'sandbox',
    issues: [
      { key: 'first', component: 'sandbox:src/main.js', rule: 'js:rule1', impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }], line: 3 },
      { key: 'second', component: 'sandbox:src/main.js', rule: 'js:rule2', type: 'CODE_SMELL', severity: 'MAJOR' },
    ],
  })
  assert.deepEqual([security.path, security.category, security.severity, security.line], ['src/main.js', 'sast', 'HIGH', 3])
  assert.equal(quality.category, 'code-quality')
  const results = ['eslint', 'semgrep', 'trivy', 'gitleaks'].map((tool) => ({ tool, status: 'completed' }))
  results.push({ tool: 'sonarqube', status: 'failed' })
  assert.equal(hasGateCoverage({ status: 'partial', results }), true)
})
