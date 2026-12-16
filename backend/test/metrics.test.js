import { posture } from '../src/posture.js'
import assert from 'node:assert/strict'
import test from 'node:test'
import { recommendations } from '../src/inspection.js'
import { counts, progress, scanSummary, remediationState } from '../src/metrics.js'

const repo = { source: 'fixture', owner: 'owner@example.org' }
const inventory = { languages: [], infrastructure: [], manifests: [], files: 1, git: false, archive: false }
const plan = recommendations(inventory, repo, {})
const scan = { status: 'completed', inventory: { plan }, results: [{ tool: 'gitleaks', status: 'completed' }], findings: [] }

test('applicability follows source structure, archive and integration settings', () => {
  const levels = (data, env = {}) => Object.fromEntries(recommendations({ ...inventory, ...data }, repo, env).map((item) => [item.tool, item.level]))
  const python = levels({ languages: ['Python'], manifests: ['requirements.txt'] })
  assert.equal(python.eslint, 'Not Applicable')
  assert.equal(python.semgrep, 'Required')
  assert.equal(python.sbom, 'Recommended')
  const docker = levels({ infrastructure: ['Dockerfile'] })
  assert.equal(docker.trivy, 'Required')
  assert.equal(docker.image, 'Not Applicable')
  assert.equal(docker.scout, 'Disabled')
  const configured = levels({ archive: true, languages: ['JavaScript'] }, {
    SONAR_ENABLED: 'true', SONAR_OWNER: repo.owner, SONAR_REPOSITORY: repo.source,
    SONAR_TOKEN: 'test', SONAR_HOST_URL: 'https://example.org', SONAR_PROJECT_KEY: 'project',
    SCOUT_ENABLED: 'true', DOCKER_SCOUT_HUB_USER: 'user', DOCKER_SCOUT_HUB_PASSWORD: 'test',
  })
  assert.equal(configured.image, 'Optional')
  assert.equal(configured.scout, 'Optional')
  assert.equal(configured.sonarqube, 'Optional')
})

test('coverage, execution errors and optional results remain distinct', () => {
  const evaluate = (changes) => scanSummary({ ...scan, ...changes }, 'HIGH', [])
  assert.equal(evaluate({}).readiness, 'READY')
  assert.equal(evaluate({ results: [] }).readiness, 'INCOMPLETE')
  assert.equal(evaluate({ results: [] }).summary.find((item) => item.tool === 'gitleaks').status, 'Skipped')
  assert.equal(evaluate({}).summary.find((item) => item.tool === 'scout').status, 'DISABLED')
  const error = { tool: 'gitleaks', status: 'failed' }
  assert.equal(evaluate({ results: [error] }).readiness, 'BLOCKED')
  assert.equal(evaluate({ results: [{ ...error, unavailable: true }] }).readiness, 'INCOMPLETE')
  assert.equal(evaluate({ status: 'partial', results: [...scan.results, { tool: 'scout', status: 'failed' }] }).readiness, 'READY')
  assert.equal(evaluate({ findings: [{ scanner: 'gitleaks', severity: 'HIGH', fingerprint: 'x' }] }).readiness, 'BLOCKED')
})

test('fixed, verified and reopened fingerprints have distinct counts', () => {
  const open = { scanner: 'gitleaks', severity: 'HIGH', fingerprint: 'one', state: 'new' }
  const fixed = { ...open, state: 'fixed' }
  const review = { action: 'approve', fingerprint: 'one', verifiedScan: 'two' }
  assert.deepEqual(counts([open, open]), { high: 1, critical: 0 })
  assert.deepEqual(counts([fixed, { ...open, fingerprint: 'two', severity: 'CRITICAL' }]), { high: 0, critical: 1 })
  assert.deepEqual(progress([fixed], []), { fixed: 1, pending: 0, verified: 0 })
  assert.deepEqual(progress([fixed, fixed], [review]), { fixed: 0, pending: 0, verified: 1 })
  assert.deepEqual(progress([{ ...open, state: 'reopened' }], [review]), { fixed: 0, pending: 1, verified: 0 })
})

test('approval, application and successful scanner evidence have distinct states', () => {
  const after = { scanStartedAt: new Date(3000), state: 'unchanged' }
  const patch = { appliedAt: new Date(2000) }
  assert.equal(remediationState({}, after), 'APPROVED')
  assert.equal(remediationState(patch, undefined), 'APPLIED')
  assert.equal(remediationState(patch, { ...after, scanStartedAt: new Date(1000) }), 'APPLIED')
  assert.equal(remediationState(patch, after), 'FAILED VERIFICATION')
  assert.equal(remediationState(patch, { ...after, state: 'fixed' }), 'APPLIED')
  assert.equal(remediationState({ ...patch, verifiedScan: 'id' }, { ...after, state: 'fixed' }), 'VERIFIED')
  assert.equal(remediationState({ ...patch, verifiedScan: 'id' }, after), 'FAILED VERIFICATION')
})

test('deployment signal requires mandatory coverage and cleared verification records', () => {
  assert.equal(scanSummary(scan, 'HIGH', []).canDeploy, true)
  assert.equal(scanSummary({ ...scan, results: [] }, 'HIGH', []).canDeploy, false)
  const unresolved = { scanner: 'trivy', fingerprint: 'unresolved', severity: 'HIGH', state: 'new' }
  assert.equal(scanSummary(scan, 'HIGH', [], [unresolved]).canDeploy, false)
  const pending = [{ action: 'approve', fingerprint: 'unresolved' }]
  assert.equal(scanSummary(scan, 'HIGH', pending, [{ ...unresolved, scanner: 'scout' }]).canDeploy, false)
  const report = posture(scan, 'HIGH', pending, [{ ...unresolved, snippet: 'private-code', title: 'private-code' }])
  assert.match(report.summary, /blocked/)
  assert.ok(report.recommendations.some(text => text.includes('pending')))
  assert.ok(!JSON.stringify(report).includes('private-code'))
})
