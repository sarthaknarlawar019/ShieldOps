import assert from 'node:assert/strict'
import { mkdir, mkdtemp, rm, rmdir, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const origin = process.env.SHIELDOPS_TEST_URL || 'http://127.0.0.1:3001'
const password = process.env.OPERATOR_PASSWORD
if (!password) throw new Error('Set OPERATOR_PASSWORD for a disposable ShieldOps instance before running this check')
const root = process.env.SHIELDOPS_TEST_ROOT || fileURLToPath(new URL('../repositories/', import.meta.url))
const account = join(root, '.accounts', 'operator')
await mkdir(account, { recursive: true })
const source = await mkdtemp(join(account, 'smoke-'))
let cookie

async function request(path, method = 'GET', data) {
  const response = await fetch(`${origin}${path}`, {
    method, signal: AbortSignal.timeout(10_000),
    headers: { ...(data && { 'Content-Type': 'application/json' }), ...(cookie && { Cookie: cookie }) },
    body: data ? JSON.stringify(data) : undefined,
  })
  if (path === '/api/login') cookie = response.headers.getSetCookie()[0]?.split(';')[0]
  assert.equal(response.ok, true, `${path} returned ${response.status}${response.ok ? '' : `: ${await response.text()}`}`)
  return response
}

async function finished(load) {
  for (let attempt = 0; attempt < 300; attempt++) {
    const item = await load()
    if (item && !['queued', 'running'].includes(item.status)) return item
    await setTimeout(1500)
  }
  throw new Error('Background job did not finish within the smoke-test limit')
}

try {
  assert.match(await (await request('/')).text(), /ShieldOps/)
  await request('/api/login', 'POST', { email: process.env.OPERATOR_EMAIL || 'operator@shieldops.local', password })
  assert.ok(cookie)
  const file = join(source, 'app.js')
  await writeFile(file, 'debugger;\nexport const ready = true;\n')
  await writeFile(join(source, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: { 'is-number': '7.0.0' } }))
  await writeFile(join(source, 'package-lock.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'fixture', version: '1.0.0', dependencies: { 'is-number': '7.0.0' } },
      'node_modules/is-number': { version: '7.0.0' } },
  }))
  const repository = await (await request('/api/repositories', 'POST', { name: 'Smoke fixture', kind: 'local', source: basename(source) })).json()
  const optional = await (await request(`/api/scanners/optional?source=${encodeURIComponent(repository.source)}`)).json()
  for (const tool of ['scout', 'sonarqube']) {
    if (optional[tool] === false) {
      await assert.rejects(request('/api/scans', 'POST', { repository: repository._id, tools: [tool] }), /400.*disabled/)
    }
  }
  async function scan(tools) {
    const job = await (await request('/api/scans', 'POST', { repository: repository._id, tools })).json()
    return finished(async () => (await request(`/api/scans/${job._id}`)).json())
  }
  const first = await scan(['eslint', 'semgrep', 'trivy', 'gitleaks', 'sbom'])
  console.log('Scanner results', JSON.stringify(first.results))
  for (const tool of ['eslint', 'semgrep', 'gitleaks', 'sbom']) assert.ok(['PASSED', 'FINDINGS'].includes(first.results.find((result) => result.tool === tool)?.status))
  if (process.env.SHIELDOPS_TEST_ALL === 'true') assert.equal(first.status, 'completed')
  const finding = first.findings.find((item) => item.rule === 'no-debugger')
  assert.equal(finding?.path, 'app.js')
  assert.equal(finding.line, 1)
  assert.equal(finding.state, 'new')
  assert.equal((await (await request(`/api/scans/${first._id}/sbom`)).json()).bomFormat, 'CycloneDX')
  const review = `/api/scans/${first._id}/findings/${finding.fingerprint}/review`
  const approval = await (await request(review, 'PUT', {
    action: 'approve', note: 'Remove debugger from the fixture', original: 'debugger;', proposed: '',
  })).json()
  await writeFile(file, 'export const ready = true;\n')
  const beforeApplication = await scan(['eslint'])
  assert.equal(beforeApplication.reviews.find(item => item.fingerprint === finding.fingerprint).status, 'APPROVED')
  await request(review, 'PUT', { action: 'applied', version: approval.updatedAt })
  await writeFile(file, 'debugger;\nexport const ready = true;\n')
  const unresolved = await scan(['eslint'])
  assert.equal(unresolved.reviews.find(item => item.fingerprint === finding.fingerprint).status, 'FAILED VERIFICATION')
  await writeFile(file, 'export const ready = true;\n')
  const verification = await scan(['eslint'])
  assert.equal(verification.findings.find((item) => item.fingerprint === finding.fingerprint)?.state, 'fixed')
  await finished(async () => {
    const details = await (await request(`/api/scans/${verification._id}`)).json()
    return details.reviews.some((item) => item.verifiedScan === verification._id) ? { status: 'completed' } : { status: 'queued' }
  })
  const report = await (await request('/api/reports', 'POST', { scan: first._id, format: 'technical' })).json()
  const result = await finished(async () => (await (await request('/api/reports')).json()).find((item) => item._id === report._id))
  assert.equal(result.status, 'completed')
  const download = await request(`/api/reports/${report._id}/pdf`)
  assert.equal(Buffer.from(await download.arrayBuffer()).subarray(0, 5).toString(), '%PDF-')
  const summary = await (await request('/api/overview')).json()
  assert.ok(summary.scans >= 2 && summary.verified >= 1)
  console.log('ShieldOps smoke test passed')
} finally {
  for (const name of ['app.js', 'package.json', 'package-lock.json']) await rm(join(source, name), { force: true })
  await rmdir(source)
}
