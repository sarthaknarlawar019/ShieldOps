import { createHash, randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { mkdir, realpath } from 'node:fs/promises'
import { join } from 'node:path'
import { branchFor, githubCloneEnv, githubUrl, sourceFor } from './sources.js'
import { run, withSnapshot } from './scanners.js'

const base = '/home/node/cleanup'
const sha = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
export function validateTarget(plan) {
  if (!sha.test(plan.revision) || !sha.test(plan.commit) || !branchFor(plan.branch) ||
      !plan.path || plan.path.length > 600 || /[\x00-\x1f\\:]/.test(plan.path) ||
      plan.path.split('/').some(part => !part || ['.','..','.git'].includes(part.toLowerCase()))) {
    throw new Error('Invalid cleanup target')
  }
  return 'refs/heads/' + plan.branch
}

async function checksum(path) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path)) hash.update(chunk)
  return hash.digest('hex')
}

function git(cwd, signal, environment = {}) {
  return async (...args) => (await run('git', [
    '-c','core.hooksPath=/dev/null','-c','credential.helper=','-c','http.followRedirects=false',
    '--no-replace-objects','--literal-pathspecs', ...args,
  ], cwd, signal, [0], { env: environment })).trim()
}

async function destination(repo) {
  sourceFor(repo.kind, repo.source)
  if (repo.kind === 'github') {
    const env = githubCloneEnv(repo, {
      SHIELDOPS_GITHUB_REPOSITORY_ID: process.env.SHIELDOPS_GITHUB_PUBLISH_ID,
      SHIELDOPS_GITHUB_TOKEN: process.env.SHIELDOPS_GITHUB_PUBLISH_TOKEN,
    })
    if (!env.GIT_CONFIG_COUNT) throw new Error('No publish authorization')
    return { url: githubUrl(repo.source), env, flags: [] }
  }
  // Only an explicitly mounted, trusted local checkout can receive a push.
  // Standard deployments mount all registered local sources read-only.
  if (process.env.LOCAL_PUBLISH_ROOT !== '/publish' || !/^(operator|[a-f0-9]{24})$/.test(repo.localAccount)) throw new Error('Read-only source')
  const url = join(process.env.LOCAL_PUBLISH_ROOT, '.accounts', repo.localAccount, repo.source, '.git')
  if (await realpath(url) !== url) throw new Error('Invalid checkout')
  // Local transports clear client-side Git configuration. Scope trust to
  // this validated fixture in the server process on Windows bind mounts.
  const server = 'git -c safe.directory=' + url + ' -c safe.directory=' + join(url,'..') + ' -c core.hooksPath=/dev/null'
  return { url, env: {}, readFlags: ['--upload-pack=' + server + ' upload-pack'],
    flags: ['--receive-pack=' + server + ' -c receive.denyCurrentBranch=ignore receive-pack'] }
}

// The backup and all edits live outside the registered checkout. Only publish
// may move a registered ref, using the scanned revision as the expected tip.
export async function historyStep(action, plan, repo, signal) {
  const ref = validateTarget(plan)
  if (!/^[0-9a-f-]{36}$/.test(plan.id)) throw new Error('Invalid workspace')
  const folder = join(base, plan.id)
  const bundle = join(folder, 'original.bundle')
  const original = join(folder, 'original.git')
  const saved = git(original, signal)
  if (action === 'backup') {
    await mkdir(folder, { mode: 0o700 })
    return withSnapshot(repo, signal, async (_, revision, dir, inventory) => {
      if (revision !== plan.revision || inventory.branch !== plan.branch) throw new Error('Stale branch')
      const source = git(join(dir, 'checkout'), signal)
      await source('merge-base','--is-ancestor',plan.commit,revision)
      await source('bundle','create',bundle,ref)
      await source('bundle','verify',bundle)
      await git(folder, signal)('clone','--bare','--single-branch','--branch',plan.branch,'--',bundle,original)
      await saved('fsck','--full','--no-dangling')
      if (await saved('rev-parse',ref) !== revision) throw new Error('Backup tip mismatch')
      return { backup: await checksum(bundle), backedUpAt: new Date() }
    })
  }
  if (await realpath(folder) !== folder || await checksum(bundle) !== plan.backup || await saved('rev-parse',ref) !== plan.revision) {
    throw new Error('Backup integrity check failed')
  }
  await saved('bundle','verify',bundle)
  if (action === 'preview') {
    const lines = await saved('log','--full-history','--format=%H',ref,'--',plan.path)
    const commits = lines.split(/\s+/).filter(id => sha.test(id))
    if (!commits.includes(plan.commit)) throw new Error('No matching change')
    return { commits: commits.slice(0,100), changes: commits.length, files: [plan.path] }
  }
  if (action === 'clean') {
    if (!plan.rotated || !plan.approvedAt || !plan.changes) throw new Error('Missing approval')
    const copy = join(folder, randomUUID() + '.git')
    await git(folder,signal)('clone','--bare','--no-local','--single-branch','--no-tags','--branch',plan.branch,'--',original,copy)
    await run('git-filter-repo', ['--path',plan.path,'--invert-paths','--prune-empty','never','--prune-degenerate','never'],
      copy, signal, [0], { home: folder })
    const parent = await git(copy,signal)('rev-parse',ref)
    await saved('fetch','--no-tags','--no-write-fetch-head','--',copy,ref)
    const tree = await saved('rev-parse',ref + '^{tree}')
    const rewritten = await saved('rev-parse',parent + '^{tree}') === tree ? parent :
      await saved('-c','user.name=ShieldOps','-c','user.email=cleanup@shieldops.invalid','commit-tree',tree,'-p',parent,'-m','Restore reviewed current tree after credential cleanup')
    if (!sha.test(rewritten) || rewritten === plan.revision || (await saved('rev-list',rewritten)).split(/\s+/).includes(plan.commit) ||
        await saved('rev-parse',rewritten + '^{tree}') !== tree) throw new Error('Rewrite did not preserve the expected tree')
    await saved('update-ref','refs/shieldops/clean',rewritten)
    return { rewritten }
  }
  if (action !== 'publish' || !plan.publishApprovedAt || !sha.test(plan.rewritten) || await saved('rev-parse','refs/shieldops/clean') !== plan.rewritten) {
    throw new Error('Missing publish approval')
  }
  const { url, env, flags, readFlags = [] } = await destination(repo)
  const remote = git(original, signal, env)
  const head = async () => (await remote('ls-remote',...readFlags,'--refs',url,ref)).split(/\s+/)[0]
  const tip = await head()
  if (tip !== plan.rewritten) {
    if (tip !== plan.revision) throw new Error('Remote changed')
    await remote('push',...flags,'--force-with-lease=' + ref + ':' + plan.revision,url,plan.rewritten + ':' + ref)
  }
  if (await head() !== plan.rewritten) throw new Error('Remote tip mismatch')
  return { publishedAt: new Date() }
}
