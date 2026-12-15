import { setTimeout } from 'node:timers/promises'

const [source, repository] = process.argv.slice(2)
if (!source || !/^[a-f0-9]{24}$/i.test(repository || '')) throw new Error('Usage: npm run gate -- <ShieldOps URL> <repository ID>')
const origin = new URL(source)
if (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname))) {
  throw new Error('Use HTTPS or a loopback URL for the ShieldOps API')
}
if (!process.env.OPERATOR_PASSWORD) throw new Error('Set OPERATOR_PASSWORD in your CI secret store')

let session
async function request(path, data) {
  const response = await fetch(new URL(`/api${path}`, origin), {
    method: data ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(15_000),
    headers: { ...(data && { 'Content-Type': 'application/json' }), ...(session && { Cookie: session }) },
    body: data ? JSON.stringify(data) : undefined,
  })
  const result = await response.json()
  if (!response.ok) throw new Error(result.error || `API request failed (${response.status})`)
  if (path === '/login') session = response.headers.getSetCookie().find((cookie) => cookie.startsWith('shieldops_session='))?.split(';')[0]
  return result
}

await request('/login', { email: process.env.OPERATOR_EMAIL || 'operator@shieldops.local', password: process.env.OPERATOR_PASSWORD })
if (!session) throw new Error('Sign-in did not return a session')
const { _id } = await request('/scans', { repository, tools: ['eslint', 'semgrep', 'trivy', 'gitleaks'] })
const deadline = Date.now() + 15 * 60_000
while (Date.now() < deadline) {
  const scan = await request(`/scans/${_id}`)
  if (!['queued', 'running'].includes(scan.status)) {
    console.log(`ShieldOps scan ${_id} ${scan.status}, policy gate ${scan.assessment.gate}`)
    process.exit(scan.assessment.gate === 'pass' ? 0 : 1)
  }
  await setTimeout(3000)
}
throw new Error(`Timed out waiting for scan ${_id}`)
