import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, rm, truncate, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import test from 'node:test'

const base = 'http://127.0.0.1:39183/api'
const password = randomUUID()

function client() {
  let cookie
  return async (path, method = 'GET', data, expected = 200) => {
    const response = await fetch(base + path, {
      method, headers: { 'Content-Type': 'application/json', ...(cookie && { cookie }) },
      body: data && JSON.stringify(data),
    })
    const session = response.headers.get('set-cookie')
    if (session) cookie = session.split(';')[0]
    const result = path.endsWith('/pdf') && response.ok ? Buffer.from(await response.arrayBuffer()) : await response.json()
    assert.equal(response.status, expected, method + ' ' + path + ' ' + (result.error || response.status))
    return result
  }
}

async function until(check) {
  for (let n = 0; n < 360; n++) {
    const result = await check()
    if (result) return result
    await sleep(1000)
  }
  assert.fail('Timed out waiting for test service or job')
}

test('private repositories, scanner pipeline and review lifecycle', { skip: process.env.SHIELDOPS_INTEGRATION !== '1' }, async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'shieldops-check-'))
  const project = 'shieldops-check-' + randomUUID()
  const files = ['-f', 'test/compose.yaml']
  if (process.env.CHECK_TRIVY_CACHE) {
    const override = join(root, 'cache.yaml')
    await writeFile(override, JSON.stringify({
      volumes: { seed: { external: true, name: process.env.CHECK_TRIVY_CACHE } },
      services: { worker: {
        volumes: ['seed:/seed:ro'],
        command: ['sh', '-ec', 'cp -r /seed/db /home/node/.cache/trivy/ && exec node src/worker.js'],
      } },
    }))
    files.push('-f', override)
  }
  const compose = (...args) => execFileSync('docker', ['compose', '-p', project, ...files, ...args], {
    cwd: new URL('../', import.meta.url), env: { ...process.env, CHECK_KEY: password, CHECK_DIR: root }, stdio: 'inherit',
  })
  t.after(async () => {
    compose('down')
    await rm(root, { recursive: true, force: true })
  })
  compose('up', '-d', '--wait', '--pull', 'never', 'mongo')
  compose('exec', '-T', 'mongo', 'mongosh', '--quiet', 'check', '--eval', `
    db.repositories.createIndex({source: 1}, {unique: true})
    db.repositories.insertMany([
      {name: "Legacy", kind: "local", owner: "legacy@example.org", source: "legacy"},
      {name: "Unassigned", kind: "local", source: "unassigned"}
    ])
  `)
  compose('up', '-d', '--pull', 'never')
  await until(() => fetch(base + '/health').then((res) => res.ok, () => false))
  const a = client()
  const b = client()
  const operator = client()
  await a('/repositories', 'GET', undefined, 401)
  await operator('/login', 'POST', { email: 'operator@shieldops.local', password })
  const legacy = client()
  await legacy('/signup', 'POST', { email: 'legacy@example.org', password }, 201)
  assert.deepEqual((await legacy('/repositories')).map((item) => item.name), [])
  const email = 'alpha@example.org'
  await a('/signup', 'POST', { email, password }, 201)
  await a('/logout', 'POST', {})
  await a('/login', 'POST', { email, password })
  await b('/signup', 'POST', { email: 'beta@example.org', password }, 201)
  const source = 'example'
  const folder = join(root, '.accounts', (await a('/session')).account, source)
  await mkdir(folder, { recursive: true })
  const file = join(folder, 'index.ts')
  await writeFile(file, 'const value: number = 1; debugger; eval("1 + 1");')
  const registration = { name: 'Alpha', kind: 'local', source, owner: 'beta@example.org' }
  const { _id: repository } = await a('/repositories', 'POST', registration, 201)
  const beta = await b('/repositories', 'POST', { ...registration, name: 'Beta' }, 201)
  assert.deepEqual((await a('/repositories')).map((item) => item._id), [repository])
  assert.deepEqual((await b('/repositories')).map((item) => item.name), ['Beta'])
  assert.deepEqual(await operator('/repositories'), [])
  const inspect = '/repositories/' + repository + '/inspection'
  const info = await a(inspect)
  const archive = join(folder, 'image.tar')
  await writeFile(archive, '')
  await truncate(archive, 256 * 1024 * 1024 + 1)
  assert.equal((await a(inspect)).archive, false)
  await rm(archive)
  assert.equal(info.plan.find((item) => item.tool === 'eslint').level, 'Required')
  const run = async (tools) => {
    const scan = await a('/scans', 'POST', { repository, tools }, 202)
    return until(async () => {
      const detail = await a('/scans/' + scan._id)
      return !['queued', 'running'].includes(detail.status) && detail
    })
  }
  const tools = ['eslint', 'semgrep', 'gitleaks']
  const first = await run(tools)
  for (const tool of ['scout', 'sonarqube']) assert.equal(first.assessment.summary.find((item) => item.tool === tool).status, 'DISABLED')
  assert.equal(first.assessment.summary.find((item) => item.tool === 'image').status, 'NOT APPLICABLE')
  assert.equal(first.status, 'completed', JSON.stringify(first.results))
  assert.equal(first.assessment.readiness, 'BLOCKED')
  assert.equal(first.assessment.counts.HIGH, 1)
  const path = '/scans/' + first._id
  const finding = first.findings.find((item) => item.scanner === 'eslint')
  assert.ok(finding)
  const review = path + '/findings/' + finding.fingerprint + '/review'
  await a(review, 'PUT', { action: 'triage', decision: 'closed' })
  assert.equal((await a(path)).findings[0].state, 'new')
  assert.equal((await a(path)).reviews[0].decision, 'closed')
  await a(review, 'PUT', { action: 'triage', decision: 'open' })
  assert.equal((await a(path)).reviews[0].reviewer, email)
  const proposal = { original: 'debugger;', proposed: '', note: 'Remove debugger' }
  const rejected = await a(review, 'PUT', { action: 'reject', ...proposal })
  await a(review, 'PUT', { action: 'prepare', version: rejected.updatedAt }, 409)
  assert.equal((await a('/overview')).pending, 0)
  const approved = await a(review, 'PUT', { action: 'approve', ...proposal })
  assert.equal(approved.reviewer, email)
  assert.ok(approved.approvedAt)
  assert.equal((await a('/overview')).tracked[0].status, 'APPROVED')
  const version = approved.updatedAt
  await a(review, 'PUT', { action: 'prepare', version: new Date(0).toISOString() }, 409)
  await b(review, 'PUT', { action: 'prepare', version }, 404)
  assert.equal((await a(review, 'PUT', { action: 'prepare', version })).original, proposal.original)
  assert.ok((await a(review, 'PUT', { action: 'applied', version })).appliedAt)
  assert.equal((await a('/overview')).tracked[0].status, 'APPLIED')
  await a(review, 'PUT', { action: 'applied', version }, 409)
  await b('/repositories/' + first.repository._id + '/assistant', 'POST', { mode: 'chat', question: 'Review', history: [] }, 404)
  assert.equal((await a('/overview')).pending, 1)
  await writeFile(file, 'const value: number = 1;')
  const second = await run(tools)
  assert.equal(second.findings[0].state, 'fixed')
  await until(async () => (await a('/overview')).verified === 1)
  assert.equal((await a('/scans/' + second._id)).assessment.readiness, 'READY')
  const fixed = second.findings.find((item) => item.scanner === 'semgrep')
  const history = await a('/scans?repository=' + repository)
  assert.deepEqual(history.map((scan) => scan.counts.high), [0, 1])
  assert.equal(history[0].findings, undefined)
  const summary = await a('/overview')
  assert.equal(summary.tracked[0].status, 'VERIFIED')
  assert.equal(summary.pending, 0)
  assert.equal(summary.fixed, 1)
  assert.deepEqual(summary.trend.map((item) => item.high), [1, 0])
  assert.ok(summary.trend[0].date < summary.trend[1].date)
  await a('/scans/' + second._id + '/findings/' + fixed.fingerprint + '/review', 'PUT', { action: 'verify' })
  assert.equal((await a('/overview')).verified, 1)
  assert.equal((await a('/overview')).pending, 1)
  const third = await run(tools)
  await until(async () => (await a('/overview')).verified === 2)
  await writeFile(join(folder, 'package.json'), '{"name":"fixture","version":"1.0.0"}')
  await writeFile(join(folder, 'Dockerfile'), 'FROM scratch')
  const changed = await a(inspect)
  assert.deepEqual(changed.infrastructure, ['Dockerfile'])
  assert.deepEqual(changed.manifests, ['package.json'])
  assert.equal(changed.archive, false)
  await writeFile(join(folder, 'package-lock.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'fixture', version: '1.0.0', dependencies: { 'is-number': '7.0.0' } },
      'node_modules/is-number': { version: '7.0.0' } },
  }))
  const inventory = await run(['sbom', 'trivy'])
  assert.equal(inventory.status, 'completed', JSON.stringify(inventory.results))
  const sbom = '/scans/' + inventory._id + '/sbom'
  const artifact = await a(sbom)
  assert.equal(artifact.bomFormat, 'CycloneDX')
  assert.ok(artifact.components.some(row => row.name === 'is-number' && row.version === '7.0.0'))
  assert.equal(inventory.results[0].count, artifact.components.length)
  assert.ok(inventory.findings.some(row => row.category === 'infrastructure'))
  t.diagnostic('Trivy filesystem and SBOM ' + JSON.stringify(inventory.results))
  assert.notEqual(inventory.assessment.readiness, 'READY')
  const report = { scan: first._id, format: 'technical' }
  const pdf = await a('/reports', 'POST', report, 202)
  await until(async () => (await a('/reports'))[0].status === 'completed')
  const download = '/reports/' + pdf._id + '/pdf'
  assert.equal((await a(download)).subarray(0, 5).toString(), '%PDF-')
  for (const route of [path, sbom, download, inspect, '/repositories/' + repository + '/findings',
    '/secrets/' + first._id, '/secrets/' + first._id + '/' + finding.fingerprint,
    ...['scans', 'overview', 'secrets'].map((name) => '/' + name + '?repository=' + repository)]) {
    await b(route, 'GET', undefined, 404)
  }
  await b('/scans', 'POST', { repository, tools }, 404)
  await b('/reports', 'POST', report, 404)
  await b(review, 'PUT', { action: 'triage', decision: 'open' }, 404)
  await b(path + '/cancel', 'POST', {}, 404)
  await b('/repositories/' + repository + '/policy', 'PATCH', { threshold: 'LOW' }, 404)
  await b('/repositories/' + repository, 'DELETE', { confirmation: 'Alpha' }, 404)
  assert.deepEqual(await b('/reports'), [])
  assert.deepEqual(await b('/scans'), [])
  assert.equal((await b('/overview')).scans, 0)
  await a('/repositories', 'POST', { ...registration, name: 'Other', source: 'second' }, 201)
  assert.equal((await a('/overview')).repositories, 2)
  assert.equal((await a('/overview?repository=' + repository)).repositories, 1)
  assert.equal((await a('/overview')).scans, 4)
  assert.deepEqual((await a('/overview?repository=' + repository)).trend.map((point) => point.id), [first._id, second._id, third._id, inventory._id])

  const sql = join(folder, 'sql')
  await mkdir(sql)
  const template = "\x60SELECT * FROM users WHERE username = '${username}'\x60"
  await writeFile(join(sql, 'query.js'), '// query\nconst query = ' + template)
  const unsafe = await run(['semgrep'])
  const issue = unsafe.findings.find((item) => item.rule.endsWith('javascript.interpolated-sql'))
  assert.ok(issue, JSON.stringify(unsafe.results))
  assert.equal(issue.path, 'sql/query.js')
  assert.equal(issue.line, 2)
  assert.equal(issue.severity, 'HIGH')
  assert.equal(issue.snippet, 'const query = ' + template)
  assert.match(issue.remediation, /placeholder/)
  assert.equal(unsafe.assessment.readiness, 'BLOCKED')
  await writeFile(join(sql, 'query.js'), issue.example)
  const safe = await run(['semgrep'])
  assert.equal(safe.results[0].count, 0)
  assert.equal(safe.findings.find((row) => row.fingerprint === issue.fingerprint).state, 'fixed')

  const betaFolder = join(root, '.accounts', (await b('/session')).account, source)
  await mkdir(betaFolder, { recursive: true })
  await writeFile(join(betaFolder, 'beta.js'), 'const value = 2')
  const betaJob = await b('/scans', 'POST', { repository: beta._id, tools: ['eslint', 'gitleaks'] }, 202)
  await until(async () => {
    const result = await b('/scans/' + betaJob._id)
    if (['running', 'queued'].includes(result.status)) return false
    assert.deepEqual(result.results.map(row => row.status), ['PASSED', 'PASSED'])
    assert.equal(result.findings.length, 0)
    return true
  })
  await a('/scans/' + betaJob._id, 'GET', undefined, 404)
  const secretDir = join(folder, 'secrets')
  await mkdir(secretDir)
  const secretFile = join(secretDir, 'config.js')
  const dummy = 'SyntheticOnly-2727!'
  await writeFile(secretFile, 'const dbPassword = "' + dummy + '"\n')
  const leak = await run(['gitleaks'])
  assert.equal(leak.results[0].status, 'FINDINGS', JSON.stringify(leak.results))
  assert.ok(leak.findings.some(row => row.path === 'secrets/config.js' && row.line === 1 && row.rule === 'shieldops-credential-assignment'))
  assert.ok(!JSON.stringify([leak, await a('/secrets/' + leak._id)]).includes(dummy))
  await writeFile(secretFile, 'const dbPassword = process.env.DB_PASSWORD\nconst apiKey = "YOUR_API_KEY"\n')
  const clean = await run(['gitleaks'])
  assert.equal(clean.results[0].status, 'PASSED', JSON.stringify(clean.results))
  assert.ok(clean.findings.some(row => row.newlyResolved))
  const git = (...args) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
    '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=NUL', ...args], { cwd: folder, encoding: 'utf8' }).trim()
  // Exclude the intentionally failing infrastructure fixture from the clean Git baseline.
  await rm(join(folder, 'Dockerfile'))
  git('init', '-q', '-b', 'main')
  function commit() {
    git('add', '.')
    git('commit', '-qm', 'Synthetic fixture')
    return git('rev-parse', 'HEAD')
  }
  await writeFile(secretFile, 'const accessToken = "' + dummy + '"\n')
  const one = commit()
  const added = await run(['gitleaks', 'eslint'])
  assert.equal(added.revision, one, JSON.stringify([added.error, added.results]))
  assert.equal(added.inventory.branch, 'main')
  assert.ok(added.findings.some(row => row.commit === one && row.path === 'secrets/config.js'), JSON.stringify(added.results))
  const exposed = added.findings.find(row => row.commit === one)
  assert.equal(exposed.exposure, 'current')
  await a('/scans/' + added._id + '/findings/' + exposed.fingerprint + '/review', 'PUT', {
    action: 'approve', note: 'Revoke or rotate the credential and remove it from source control', original: '', proposed: '',
  })
  await writeFile(secretFile, 'const username = process.env.DB_USERNAME\nconst password = process.env.DB_PASSWORD\ndebugger;\n')
  const two = commit()
  const changedCommit = await run(['gitleaks', 'eslint'])
  assert.equal(changedCommit.revision, two)
  assert.equal(changedCommit.inventory.changes.previousRevision, one)
  assert.equal(changedCommit.inventory.changes.relation, 'newer')
  assert.deepEqual(changedCommit.inventory.changes.commits, [two])
  assert.equal(changedCommit.findings.find(row => row.fingerprint === exposed.fingerprint)?.exposure, 'history')
  assert.ok(changedCommit.assessment.reasons.some(reason => reason.includes('Git history only')))
  assert.ok(changedCommit.reviews.some(review => review.fingerprint === exposed.fingerprint && !review.verifiedScan))
  assert.ok(!JSON.stringify(changedCommit).includes(dummy))
  const secretDetails = await a('/secrets/' + changedCommit._id + '/' + exposed.fingerprint)
  assert.deepEqual(secretDetails.history.map(row => row.exposure), ['current', 'history'])
  assert.equal(secretDetails.finding.exposure, 'history')
  assert.ok(!JSON.stringify(secretDetails).includes(dummy))
  assert.ok(changedCommit.findings.some(row => row.fingerprint === exposed.fingerprint && row.state === 'removed' && row.removedFromSource), JSON.stringify(changedCommit.results))
  assert.ok(changedCommit.findings.some(row => row.scanner === 'eslint' && row.state === 'new'))
  const repeated = await run(['gitleaks'])
  const retained = repeated.findings.find(row => row.fingerprint === exposed.fingerprint)
  assert.equal(retained.state, 'removed')
  assert.equal(retained.commit, one)
  assert.equal(repeated.assessment.exposure.current, 0)
  assert.equal(repeated.assessment.exposure.removed, repeated.assessment.exposure.historical)
  const historical = await a('/secrets/' + repeated._id + '?exposure=historical&status=removed')
  assert.ok(historical.findings.some(row => row.fingerprint === exposed.fingerprint))
  assert.equal((await a('/secrets/' + repeated._id + '?exposure=current')).matches, 0)
  await rm(secretFile)
  const three = commit()
  git('checkout', '-qb', 'other')
  await writeFile(file, 'debugger;')
  commit()
  git('checkout', '-q', 'main')
  const removed = await run(['eslint'])
  assert.equal(removed.revision, three)
  assert.ok(removed.findings.some(row => row.newlyResolved))
  assert.ok((await a('/scans/' + changedCommit._id)).findings.some(row => row.state === 'new'))
  // A selected branch can differ from the working directory's HEAD.
  const branchSource = 'selected'
  git('clone', '--quiet', '--no-local', '.', join(folder, '..', branchSource))
  const selected = await a('/repositories', 'POST', { name: 'Pinned branch', kind: 'local', source: branchSource, branch: 'main' }, 201)
  const selectedFolder = join(folder, '..', branchSource)
  execFileSync('git', ['checkout', '-q', 'other'], { cwd: selectedFolder })
  const branchJob = await a('/scans', 'POST', { repository: selected._id, tools: ['eslint'] }, 202)
  const branchScan = await until(async () => {
    const result = await a('/scans/' + branchJob._id)
    return !['queued', 'running'].includes(result.status) && result
  })
  assert.equal(branchScan.revision, three)
  assert.equal(branchScan.results[0].status, 'PASSED')
  t.diagnostic('Verified archive secrets, redaction, Git history and three consecutive commits')

  if (process.env.CHECK_CLEANUP) {
    const { chromium } = await import('playwright-core')
    const baseline = await run(['gitleaks'])
    const path = '/scans/' + baseline._id + '/findings/' + exposed.fingerprint + '/cleanup'
    await client()(path, 'GET', undefined, 401)
    await b(path, 'GET', undefined, 404)
    await b(path, 'POST', { action: 'backup', rotated: true }, 404)
    await a(path, 'POST', { action: 'backup', rotated: false }, 400)
    await a(path, 'POST', { action: 'preview' }, 409)
    await a(path, 'POST', { action: 'clean', rotated: true, approved: true, backup: '0'.repeat(64) }, 409)
    const before = git('rev-parse', 'HEAD^{tree}')
    const verified = (await a('/overview')).verified
    const browser = await chromium.launch({ channel: 'chrome', headless: true })
    try {
      const page = await browser.newPage()
      const response = await page.request.post(base + '/login', { data: { email, password } })
      assert.ok(response.ok())
      await page.goto(new URL(base).origin + '/scans/' + baseline._id + '?finding=' + exposed.fingerprint)
      const simulate = page.getByRole('button', { name: 'Simulate Historical Cleanup' })
      const demo = page.getByRole('dialog', { name: 'Historical cleanup demo' })
      const start = demo.getByRole('button', { name: 'Start simulation' })
      const requests = []
      const watch = req => {
        if (req.url().includes('/cleanup') || req.method() !== 'GET') requests.push(req.method())
      }
      page.on('request', watch)
      await simulate.click()
      assert.ok(await demo.getByText('SIMULATED', { exact: true }).isVisible())
      await start.click()
      await demo.getByRole('button', { name: 'Stop simulation' }).click()
      await simulate.click()
      await start.click()
      for (const name of ['Backup', 'History cleanup', 'Gitleaks rescan', 'Verification']) {
        await demo.locator('[aria-current="step"]').filter({ hasText: name }).waitFor({ timeout: 10000 })
      }
      await demo.getByText('SIMULATED · Example result').waitFor({ timeout: 10000 })
      assert.ok(await demo.getByText('Historical Findings: 0').isVisible())
      assert.ok(await demo.getByText('Remediation Progress: 1/1').isVisible())
      await demo.getByRole('button', { name: 'Simulate rescan' }).click()
      await demo.getByText('Gitleaks · 0 current · 0 historical').waitFor()
      assert.equal(await demo.getByText(/VERIFIED FIXED/).count(), 0)
      await demo.getByRole('button', { name: 'Close demo' }).click()
      await simulate.click()
      await start.waitFor()
      assert.equal(await demo.getByText('Historical Findings: 0').count(), 0)
      await demo.getByRole('button', { name: 'Cancel' }).click()
      page.off('request', watch)
      assert.deepEqual(requests, [])
      assert.equal(git('rev-parse', 'HEAD'), baseline.revision)
      const unchanged = await a('/scans/' + baseline._id)
      for (const key of ['findings', 'reviews', 'assessment']) assert.deepEqual(unchanged[key], baseline[key])
      assert.equal((await a('/overview')).verified, verified)
      t.diagnostic('Simulation discarded without sending cleanup requests or changing security evidence')
      const initiated = page.waitForResponse(res => res.url() === base + path && res.request().method() === 'GET')
      await page.getByRole('button', { name: 'Clean Git History', exact: true }).click()
      assert.ok((await initiated).ok())
      const dialog = page.getByRole('dialog')
      const button = name => dialog.getByRole('button', { name, exact: true })
      const waitFor = async name => {
        await dialog.getByRole('alert').or(button(name)).first().waitFor({ timeout: 90000 })
        if (await dialog.getByRole('alert').count()) assert.fail(await dialog.getByRole('alert').first().innerText())
      }
      assert.ok(await button('Create Backup').isDisabled())
      await dialog.getByRole('checkbox').check()
      await button('Create Backup').click()
      await waitFor('Preview Cleanup')
      assert.match((await a(path)).backup, /^[a-f0-9]{64}$/)
      await button('Preview Cleanup').click()
      await waitFor('Approve and Clean History')
      const preview = await a(path)
      assert.ok(preview.commits.includes(one))
      assert.deepEqual(preview.files, ['secrets/config.js'])
      assert.ok(!(await dialog.innerText()).includes(dummy))
      await button('Approve and Clean History').click()
      await waitFor('Publish Rewritten History')
      assert.equal(git('rev-parse','HEAD'), three)
      assert.equal((await a('/overview')).verified, verified)
      const staged = await a(path)
      await button('Close cleanup').click()
      const refreshed = await run(['gitleaks'])
      const resumed = await a(path.replace(baseline._id, refreshed._id))
      assert.equal(resumed.id, staged.id)
      assert.equal(resumed.rewritten, staged.rewritten)
      await page.goto(new URL(base).origin + '/scans/' + refreshed._id)
      await page.getByRole('button', { name: 'Resolve history', exact: true }).click()
      await dialog.getByText(/Local cleanup saved/).waitFor()
      await waitFor('Publish Rewritten History')
      assert.equal(git('rev-parse','HEAD'), three)
      await a(path, 'POST', { action: 'publish', rewritten: staged.rewritten, confirmation: 'wrong' }, 400)
      await button('Publish Rewritten History').click()
      assert.ok(await button('Confirm force-push').isDisabled())
      await dialog.getByRole('textbox').fill('PUBLISH ' + source + '/main')
      await button('Confirm force-push').click()
      await dialog.getByText(/VERIFIED FIXED/).or(dialog.getByRole('alert')).first().waitFor({ timeout: 90000 })
      const final = await a(path)
      assert.equal(final.state, 'verified', final.error)
      assert.equal(git('rev-parse','HEAD'), staged.rewritten)
      assert.equal(git('rev-parse','HEAD^{tree}'), before)
      assert.ok(!git('rev-list','main').includes(one))
      const check = await a('/scans/' + final.verification)
      assert.equal(check.revision, staged.rewritten)
      assert.equal(check.findings.find(f => f.fingerprint === exposed.fingerprint)?.state, 'fixed')
      assert.ok(check.reviews.some(r => r.verifiedScan === final.verification && r.fingerprint === exposed.fingerprint))
      assert.equal((await a('/overview')).verified, verified + 1)
      const required = baseline.assessment.summary.filter(item => item.level === 'Required').map(item => item.tool)
      assert.deepEqual(new Set(check.tools), new Set(required))
      await dialog.getByText('Gitleaks · 0 current · 0 historical').waitFor()
      const again = await run(required)
      for (const scan of [check, again]) {
        assert.equal(scan.assessment.exposure.current, 0)
        assert.equal(scan.assessment.exposure.historical, 0)
        assert.equal(scan.assessment.remediation.verified, verified + 1)
        assert.equal(scan.assessment.remediation.pending, 0)
        assert.equal(scan.assessment.canDeploy, true, JSON.stringify(scan.assessment.reasons))
      }
      await page.goto(new URL(base).origin + '/?repository=' + repository)
      await page.getByText('CAN DEPLOY', { exact: true }).waitFor()
      await page.getByText('Gitleaks · 0 current · 0 historical').waitFor()
      t.diagnostic('Chrome verified backup, preview, isolated rewrite, confirmed publication and automatic Gitleaks verification')
    } finally { await browser.close() }
  }

  if (process.env.CHECK_LOCAL_DEMO) {
    execFileSync('git', ['clone', '-q', '--no-local', '--single-branch', process.env.CHECK_LOCAL_DEMO, join(folder, '..', 'demo-check')])
    const demo = await a('/repositories', 'POST', { name: 'Demo', kind: 'local', source: 'demo-check' }, 201)
    const job = await a('/scans', 'POST', { repository: demo._id, tools: ['gitleaks', 'semgrep', 'eslint'] }, 202)
    const detail = await until(async () => {
      const result = await a('/scans/' + job._id)
      return !['queued', 'running'].includes(result.status) && result
    })
    const rows = detail.findings.filter(row => row.scanner === 'gitleaks' && row.path === 'secrets/config.js')
    t.diagnostic(JSON.stringify({ revision: detail.revision, results: detail.results, history: rows.map(row => [row.exposure, row.commit, row.line]) }))
    assert.equal(detail.status, 'completed')
    assert.ok(rows.length && rows.every(row => row.exposure === 'history' && row.commit !== detail.revision))
  }

  if (process.env.CHECK_DEMO) {
    const demo = await a('/repositories', 'POST', { name: 'SQL regression', kind: 'github', source: 'sarthaknarlawar019/Demo', branch: 'main' }, 201)
    const job = await a('/scans', 'POST', { repository: demo._id, tools: ['semgrep'] }, 202)
    const detail = await until(async () => {
      const result = await a('/scans/' + job._id)
      return !['queued', 'running'].includes(result.status) && result
    })
    assert.match(detail.revision, /^[a-f0-9]{40}$/)
    const match = detail.findings.find((row) => row.path === 'sql/vulnerable.js' && row.rule === issue.rule)
    assert.equal(match?.line, 2)
    assert.equal(match.severity, 'HIGH')
    assert.ok(match.snippet.includes(template))
    assert.equal(detail.assessment.readiness, 'BLOCKED')
    t.diagnostic('Pinned Demo SQL regression passed')
  }

  assert.equal((await run(['image'])).results[0].status, 'NOT APPLICABLE')
  if (process.env.CHECK_IMAGE) {
    await writeFile(archive, '')
    assert.equal((await run(['image'])).results[0].status, 'FAILED')
    execFileSync('docker', ['image', 'save', '-o', archive, process.env.CHECK_IMAGE])
    assert.equal((await a(inspect)).archive, true)
    const image = await run(['image'])
    assert.equal(image.status, 'completed', JSON.stringify(image.results))
    const blocking = image.findings.some((row) => ['HIGH', 'CRITICAL'].includes(row.severity))
    assert.equal(image.assessment.readiness, blocking ? 'BLOCKED' : 'INCOMPLETE')
    t.diagnostic('Trivy image checks completed with ' + image.results[0].count + ' observations and readiness ' + image.assessment.readiness)
  }

  const logs = execFileSync('docker', ['compose', '-p', project, ...files, 'logs', '--no-color', 'api', 'worker'], {
    cwd: new URL('../', import.meta.url), env: { ...process.env, CHECK_KEY: password, CHECK_DIR: root }, encoding: 'utf8',
  })
  assert.ok(!logs.includes(dummy), 'Raw dummy credential appeared in service logs')
  execFileSync(process.execPath, ['scripts/smoke.mjs'], {
    cwd: new URL('../../', import.meta.url), stdio: 'inherit',
    env: { ...process.env, OPERATOR_EMAIL: 'operator@shieldops.local', OPERATOR_PASSWORD: password,
      SHIELDOPS_TEST_URL: new URL(base).origin, SHIELDOPS_TEST_ROOT: root, SHIELDOPS_TEST_ALL: 'true' },
  })
})
