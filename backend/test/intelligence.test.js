import { consult, repositoryContext } from '../src/assistant.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { issues, analyze } from '../src/intelligence.js'
import { parseFindings } from '../src/findings.js'

const dependency = { fingerprint: 'a', scanner: 'trivy', severity: 'HIGH', cve: 'CVE-2020-1234', installedVersion: '1', packageName: '@demo/lib', packageEcosystem: 'npm' }

test('correlate reports without merging different versions or resolved observations', () => {
  const [code] = parseFindings('eslint', [{ filePath: 'src/main.js', source: "import lib from '@demo/lib/core'", messages: [{ ruleId: 'test', severity: 1, line: 1 }] }])
  const results = issues([code, dependency, { ...dependency, scanner: 'image', fingerprint: 'b' },
    { ...dependency, installedVersion: '2', fingerprint: 'c' }, { ...dependency, state: 'fixed', fingerprint: 'd' }], 'HIGH')
  assert.equal(results.length, 3)
  assert.deepEqual(results[0].members, ['b', 'a'])
  assert.deepEqual(results[0].links, [code.fingerprint])
  assert.ok(results[0].score > results[1].score)
  assert.ok(results[0].reasons.includes('multiple scanners'))
  assert.ok(!JSON.stringify(code).includes('@demo/lib'))
})

test('current exposure outweighs historical evidence and secrets cannot be submitted', async () => {
  const secret = { category: 'secret', severity: 'HIGH', fingerprint: 'history', exposure: 'history' }
  assert.equal(issues([secret, { ...secret, fingerprint: 'now', exposure: 'current' }], 'HIGH')[0].fingerprint, 'now')
  await assert.rejects(analyze(secret, {}, 'HIGH', '', assert.fail), /Excluded/)
})

test('model receives only selected context and cannot supply an unsolicited patch', async () => {
  const reply = { cause: 'Cause', impact: 'Impact', conditions: 'Conditions', priority: 'Priority', changes: 'Change', replacement: 'after' }
  const send = async (_, options) => {
    assert.ok(!options.body.includes('private-value'))
    return Response.json({ choices: [{ message: { content: JSON.stringify(reply) } }] })
  }
  const run = code => analyze({ ...dependency, snippet: 'private-value' }, { source: 'private-value' }, 'HIGH', code, send)
  assert.equal((await run('')).replacement, null)
  assert.equal((await run('before')).replacement, 'after')
  delete reply.cause
  await assert.rejects(run('before'))
})

test('assistant excludes source and credential fields, limits evidence and binds recommendations to actual issues', async () => {
  const findings = Array.from({ length: 55 }, (_, i) => ({
    ...dependency, fingerprint: String(i), installedVersion: String(i), snippet: 'private-code', evidence: 'private-code',
  }))
  findings.push({ scanner: 'gitleaks', category: 'secret', fingerprint: 's', path: 'private-code', title: 'private-code', severity: 'CRITICAL' })
  const snapshot = repositoryContext({ threshold: 'HIGH' }, { status: 'partial', results: [{ tool: 'eslint', status: 'FAILED', error: 'private-code' }] }, findings, '54')
  assert.equal(snapshot.context.openIssueCount, 56)
  assert.equal(snapshot.context.rows.length, 50)
  assert.equal(snapshot.context.rows[0].installed, '54')
  const send = async (_, options) => {
    assert.ok(!options.body.includes('private-code'))
    const content = JSON.stringify({ answer: 'Review', recommendations: [1,1,90].map(id => ({ id, reason: 'Upgrade' })) })
    return Response.json({ choices: [{ message: { content } }] })
  }
  for (const mode of ['chat', 'report', 'priorities']) {
    const result = await consult({ mode, question: 'Review', history: [] }, snapshot, send)
    assert.deepEqual(result.recommendations, [{ fingerprint: '54', reason: 'Upgrade' }])
    assert.equal(result.latest.checks[0].status, 'FAILED')
  }
})
