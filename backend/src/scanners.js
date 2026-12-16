import { spawn } from 'node:child_process'
import { cp, lstat, mkdtemp, readdir, readFile, realpath, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { extname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { config } from './config.js'
import { recommendations } from './inspection.js'
import { parseFindings } from './findings.js'
import { branchFor, githubCloneEnv, githubUrl, sourceFor } from './sources.js'
import { gitFailure, messages } from './snapshot-errors.js'
import { optionalScannerOptions } from './optional-scanners.js'
import { runSonarQube } from './sonarqube.js'

const assets = fileURLToPath(new URL('./scanner-config/', import.meta.url))
const ignored = new Set(['.git', 'node_modules', '.semgrepignore', '.trivyignore', '.trivyignore.yaml', 'trivy.yaml', 'trivy-secret.yaml', '.gitleaksignore', '.gitleaks.toml'])
const maxOutput = 8 * 1024 * 1024
const languages = { '.js': 'JavaScript', '.jsx': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.cts': 'TypeScript', '.mts': 'TypeScript', '.ts': 'TypeScript', '.tsx': 'TypeScript', '.py': 'Python', '.java': 'Java', '.go': 'Go', '.rs': 'Rust', '.rb': 'Ruby', '.cs': 'C#', '.php': 'PHP', '.tf': 'HCL', '.kt': 'Kotlin' }

export async function run(command, args, cwd, signal, accepted = [0], options = {}) {
  signal.throwIfAborted()
  try {
    const result = await new Promise((resolve, reject) => {
      const grouped = process.platform !== 'win32'
      const child = spawn(command, args, {
        cwd, detached: grouped, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, HOME: options.home || tmpdir(),
          GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
          GIT_TERMINAL_PROMPT: '0', SEMGREP_SEND_METRICS: 'off', TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR,
          ...options.env,
        },
      })
      const stdout = []
      const stderr = []
      let bytes = 0
      let failure
      function stop(reason) {
        if (failure) return
        failure = reason
        if (!child.pid) return
        try {
          if (grouped) process.kill(-child.pid, 'SIGKILL')
          else child.kill('SIGKILL')
        } catch { child.kill('SIGKILL') }
      }
      const abort = () => stop('canceled')
      const timeout = setTimeout(() => stop('timed out'), options.timeout ?? (command === 'trivy' ? 330_000 : 120_000))
      signal.addEventListener('abort', abort, { once: true })
      for (const [stream, chunks] of [[child.stdout, stdout], [child.stderr, stderr]]) {
        stream.on('data', chunk => {
          bytes += chunk.length
          if (bytes > maxOutput) stop('exceeded output limit')
          else chunks.push(chunk)
        })
      }
      child.on('error', error => { failure = error.code === 'ENOENT' ? 'is unavailable' : 'failed' })
      child.on('close', code => {
        clearTimeout(timeout)
        signal.removeEventListener('abort', abort)
        if (failure) return reject({ failure })
        const output = { code, stdout: Buffer.concat(stdout).toString() }
        if (accepted.includes(code)) resolve(output)
        else reject({ ...output, stderr: Buffer.concat(stderr).toString() })
      })
    })
    return options.withCode ? result : result.stdout
  } catch (error) {
    if (options.github) throw new Error(gitFailure(signal.aborted ? 'timed out' : error.failure || error.stderr))
    if (signal.aborted) throw new Error(options.label ? options.label + ' timed out or was canceled.' : 'Scan canceled')
    if (error.failure) throw new Error((options.label || command) + ' ' + error.failure)
    if (options.label && /unauthoriz|forbidden|authenticat|sign in|log\s?in|status(?: code)?[ :=]+(?:401|403)/i.test(`${error.stderr || ''}\n${error.stdout || ''}`)) {
      throw new Error(`${options.label} authentication or access failed.`)
    }
    if (command === 'trivy' && /database|vulndb|db error/i.test(error.stderr || '')) {
      throw new Error('Trivy vulnerability database unavailable. Check registry access and retry.')
    }
    if (command === 'trivy' && args[0] === 'image') {
      if (/invalid tar|failed to (?:open|parse|load).*?(?:archive|tar)|manifest\.json|index\.json/i.test(error.stderr || '')) {
        throw new Error('Invalid image archive. Create image.tar with docker image save.')
      }
    }
    throw new Error((options.label || command) + ' failed')
  }
}

async function validateTree(path) {
  let count = 0
  let size = 0
  const found = new Set()
  const expected = { eslint: 0, semgrep: 0 }
  const manifests = new Set()
  const infrastructure = new Set()
  let files = 0
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (ignored.has(entry.name.toLowerCase())) continue
      const file = join(directory, entry.name)
      if (++count > 20_000) throw new Error('Repository exceeds the file limit')
      if (entry.isDirectory()) await visit(file)
      else if (entry.isFile()) {
        if (directory === path && entry.name === 'image.tar') continue
        size += (await lstat(file)).size
        if (size > 256 * 1024 * 1024) throw new Error('Repository exceeds 256 MiB')
        if (entry.name !== 'image.tar') files++
        if (/^(package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|go\.mod|Cargo\.lock|pom\.xml|composer\.lock|Gemfile\.lock|packages\.lock\.json)$/i.test(entry.name)) manifests.add(entry.name.toLowerCase())
        if (/^(Dockerfile|Containerfile)(\..+)?$/i.test(entry.name)) infrastructure.add('Dockerfile')
        if (/\.tf$/i.test(entry.name)) infrastructure.add('Terraform')
        if (/\.ya?ml$/i.test(entry.name) && (await lstat(file)).size < 512000) {
          const yaml = await readFile(file, 'utf8')
          if (/^apiVersion:/m.test(yaml) && /^kind:/m.test(yaml)) infrastructure.add('Kubernetes')
          if (/^AWSTemplateFormatVersion:/m.test(yaml)) infrastructure.add('CloudFormation')
        }
        const language = languages[extname(entry.name).toLowerCase()]
        if (language) found.add(language)
        if (['JavaScript', 'TypeScript'].includes(language) && !/(^|[\\/])(dist|build|coverage|\.next)[\\/]/.test(relative(path, file))) expected.eslint++
        if (['JavaScript', 'TypeScript', 'Python'].includes(language)) expected.semgrep++
      } else throw new Error('Repository contains a symbolic link or unsupported file')
    }
  }
  await visit(path)
  return { expected, languages: [...found].sort(), manifests: [...manifests], infrastructure: [...infrastructure], files }
}

async function frameworksIn(snapshot) {
  const manifest = join(snapshot, 'package.json')
  try {
    const stat = await lstat(manifest)
    if (!stat.isFile() || stat.size > 128 * 1024) return []
    const { dependencies, devDependencies } = JSON.parse(await readFile(manifest, 'utf8'))
    const declared = { ...dependencies, ...devDependencies }
    return Object.entries({ react: 'React', next: 'Next.js', vue: 'Vue', svelte: 'Svelte', express: 'Express', '@nestjs/core': 'NestJS', '@angular/core': 'Angular' })
      .filter(([name]) => Object.hasOwn(declared, name)).map(([, name]) => name)
  } catch {
    return []
  }
}

// Only import local Git objects and refs. Never run Git against untrusted
// config, hooks, alternates, or a linked worktree outside the account.
async function checkoutLocal(source, checkout, signal, requested) {
  const metadata = join(source, '.git')
  await run('git', ['init', '--quiet', '--', checkout], resolve(checkout, '..'), signal)
  let bytes = 0
  let count = 0
  await cp(metadata, join(checkout, '.git'), {
    recursive: true,
    filter: async file => {
      signal.throwIfAborted()
      const name = relative(metadata, file).split(sep).join('/')
      if (name && !/^(?:HEAD|packed-refs|refs(?:\/heads(?:\/.*)?)?|objects(?:\/(?:pack|[0-9a-f]{2})(?:\/[^/]+)?)?)$/.test(name)) return false
      const stat = await lstat(file)
      if (stat.isSymbolicLink() || !(stat.isDirectory() || stat.isFile())) throw new Error('Invalid Git metadata')
      if (++count > 50000 || (bytes += stat.size) > 512 * 1024 * 1024) throw new Error('Git history exceeds limit')
      return true
    },
  })
  const branch = requested || (await run('git', ['branch', '--show-current'], checkout, signal)).trim()
  const revision = (await run('git', ['rev-parse', '--verify', (branch ? 'refs/heads/' + branch : 'HEAD') + '^{commit}'], checkout, signal)).trim()
  await run('git', ['checkout', '--quiet', '--detach', revision], checkout, signal)
  return { revision, branch }
}

const sha = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/

export async function gitChanges(checkout, revision, previous, signal) {
  const git = (...args) => run('git', args, checkout, signal)
  if (!sha.test(revision)) throw new Error('Invalid Git revision')
  const tree = (await git('rev-parse', 'HEAD^{tree}')).trim()
  const previousRevision = previous?.revision
  const base = { tree, previousRevision, previousBranch: previous?.inventory?.branch }
  if (!previousRevision) return { ...base, relation: 'initial' }
  if (revision === previousRevision) return { ...base, relation: 'unchanged', sourceChanged: false, ahead: 0, behind: 0, commits: [], files: [], fileCount: 0 }
  const unknown = { ...base, relation: 'unknown', sourceChanged: previous.inventory?.changes?.tree ? tree !== previous.inventory.changes.tree : undefined }
  if (!sha.test(previousRevision)) return unknown
  try {
    const range = previousRevision + '...' + revision
    const [behind, ahead] = (await git('rev-list', '--left-right', '--count', range)).trim().split(/\s+/).map(Number)
    const relation = !behind ? 'newer' : !ahead ? 'older' : 'diverged'
    const commits = (await git('rev-list', '--max-count=50', previousRevision + '..' + revision)).trim().split('\n').filter(Boolean)
    const fields = (await git('diff', '--no-ext-diff', '--no-textconv', '--name-status', '-z', '-M', previousRevision, revision, '--')).split('\0')
    const files = []
    let fileCount = 0
    for (let i = 0; i < fields.length - 1;) {
      const code = fields[i++][0]
      const from = code === 'R' ? fields[i++] : undefined
      const path = fields[i++]
      if (++fileCount <= 100) files.push({ status: ({ A: 'added', D: 'deleted', R: 'renamed' })[code] || 'modified', from, path })
    }
    return { ...base, relation, ahead, behind, commits, files, fileCount, sourceChanged: fileCount > 0 }
  } catch {
    signal.throwIfAborted()
    // A branch change or history rewrite can leave the old object outside this clone.
    return unknown
  }
}

export async function withSnapshot(repository, signal, work, { inspection = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'shieldops-'))
  const snapshot = join(directory, 'source')
  try {
    sourceFor(repository.kind, repository.source)
    const checkout = join(directory, 'checkout')
    let source
    let localRoot
    let revision = ''
    let branch = ''
    if (repository.kind === 'github') {
      source = checkout
      const requestedBranch = branchFor(repository.branch)
      await run('git', [
        '-c', 'http.followRedirects=false', '-c', 'credential.helper=', '-c', 'core.hooksPath=/dev/null',
        '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
        'clone', '--no-tags', '--single-branch', ...(inspection ? ['--depth=1'] : []),
        ...(requestedBranch ? ['--branch', requestedBranch] : []), '--', githubUrl(repository.source), source,
      ], directory, signal, [0], { github: true, env: githubCloneEnv(repository) })
      revision = (await run('git', ['rev-parse', 'HEAD'], source, signal, [0], { github: true })).trim()
      branch = (await run('git', ['branch', '--show-current'], source, signal)).trim()
      if (!branch || (requestedBranch && branch !== requestedBranch)) throw new Error(messages.branch)
    } else {
      const base = await realpath(config.sourceDir)
      const root = repository.localAccount ? join(base, '.accounts', String(repository.localAccount)) : base
      source = join(root, repository.source)
      const path = await realpath(source)
      if (path !== source) throw new Error('Invalid local repository location')
      const relation = relative(root, path)
      if (!relation || relation === '..' || relation.startsWith(`..${sep}`) || isAbsolute(relation) || (await lstat(source)).isSymbolicLink()) {
        throw new Error('Repository folder must be inside SOURCE_DIR')
      }
      localRoot = source = path
      const metadata = await lstat(join(path, '.git')).catch(error => {
        if (error.code !== 'ENOENT') throw error
      })
      if (metadata) {
        try {
          if (!metadata.isDirectory()) throw new Error('Unsupported Git layout')
          const head = await checkoutLocal(path, checkout, signal, branchFor(repository.branch))
          revision = head.revision
          branch = head.branch
          source = checkout
        } catch {
          throw new Error('Git snapshot failed. Check local branch, commit, history size and standalone .git directory.')
        }
      } else if (repository.branch) throw new Error('Git snapshot requires a Git repository for branch selection.')
    }
    const git = Boolean(revision)
    await validateTree(source)
    await cp(source, snapshot, { recursive: true, filter: (file) => file !== join(source, 'image.tar') && !ignored.has(file.split(sep).at(-1).toLowerCase()) })
    const detected = await validateTree(snapshot)
    let imagePath
    let archiveError
    let archive
    try {
      imagePath = await findImageArchive(repository.id, localRoot || source)
      archive = await lstat(imagePath)
      if (!archive.isFile() || !archive.size || archive.size > 256 * 1024 * 1024) archiveError = 'Invalid image.tar. Supply a nonempty regular file up to 256 MiB.'
    } catch (error) {
      if (error.code !== 'ENOENT') archiveError = 'Invalid image archive location or permissions.'
    }
    const inventory = {
      ...detected, git, branch, revision, source: repository.kind === 'github' ? githubUrl(repository.source) : repository.source,
      scannedAt: new Date().toISOString(), frameworks: await frameworksIn(snapshot),
      archive: Boolean(archive && !archiveError), archiveError,
      archiveHelp: `For optional image scanning, create repositories/.shieldops-images/${repository.id}/ and run docker image save -o repositories/.shieldops-images/${repository.id}/image.tar IMAGE:TAG (or place image.tar at the source root). Use a nonempty archive up to 256 MiB.`,
    }
    inventory.plan = recommendations(inventory, repository)
    return await work(snapshot, revision, directory, inventory, inventory.archive ? imagePath : null)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

async function findImageArchive(repositoryId, snapshot) {
  const local = join(snapshot, 'image.tar')
  if (!/^[a-f0-9]{24}$/i.test(String(repositoryId))) return local
  const base = await realpath(config.sourceDir).catch((error) => {
    if (error.code === 'ENOENT') return null
    throw error
  })
  if (!base) return local
  const attached = join(base, '.shieldops-images', String(repositoryId), 'image.tar')
  const actual = await realpath(attached).catch((error) => {
    if (error.code === 'ENOENT') return null
    throw error
  })
  if (actual && actual !== attached) throw new Error('Invalid image archive location. Use the repository’s archive folder without symbolic links.')
  return actual || local
}

export async function scanTool(tool, snapshot, directory, signal, repositoryId, context = {}) {
  let output
  const report = join(directory, `${tool}.json`)
  switch (tool) {
    case 'eslint': {
      const cli = fileURLToPath(import.meta.resolve('eslint/package.json'))
      const lint = await run(process.execPath, [resolve(cli, '../bin/eslint.js'), '--no-config-lookup', '--config', join(assets, 'eslint.config.mjs'), '--no-inline-config', '--format', 'json', '.'], snapshot, signal, [0, 1], { label: 'ESLint', withCode: true })
      const files = JSON.parse(lint.stdout)
      if (!Array.isArray(files) || !files.length || files.some(file => file.fatalErrorCount || !Array.isArray(file.messages))) throw new Error('ESLint could not parse the source files')
      if (lint.code && !files.some(file => file.messages.length)) throw new Error('Invalid ESLint exit code and report combination')
      if (new Set(files.map(file => file.filePath)).size < context.inventory?.expected?.eslint) throw new Error('ESLint skipped source files')
      for (const file of files) file.filePath = relative(snapshot, file.filePath)
      return parseFindings(tool, files)
    }
    case 'semgrep': {
      output = await run('semgrep', ['scan', '--config', join(assets, 'semgrep.yml'), '--metrics', 'off', '--no-git-ignore', '--disable-version-check', '--json', '.'], snapshot, signal)
      const data = JSON.parse(output)
      if (!Array.isArray(data.paths?.scanned) || !data.paths.scanned.length || new Set(data.paths.scanned).size < context.inventory?.expected?.semgrep) {
        throw new Error('Semgrep skipped source files. Check file sizes, language support and ignore rules.')
      }
      if (!Array.isArray(data.results) || !Array.isArray(data.errors) || data.results.length > 400) throw new Error('Invalid Semgrep report')
      // CLI JSON may omit source text. Read the reported lines from this snapshot.
      let lastFile
      let lines
      for (const item of (data.results || []).slice(0, 400)) {
        const file = resolve(snapshot, item.path)
        const start = item.start?.line
        const end = item.end?.line
        if (!file.startsWith(snapshot + sep) || !Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 1 || end < start || !Number.isSafeInteger(item.start.col) || !item.check_id || !['ERROR', 'WARNING', 'INFO'].includes(item.extra?.severity)) throw new Error('Invalid Semgrep observation')
        if (lastFile !== file) {
          lines = (await readFile(file, 'utf8')).split(/\r?\n/)
          lastFile = file
        }
        if (end > lines.length) throw new Error('Invalid Semgrep file location')
        const snippet = lines.slice(start - 1, end).join('\n')
        item.sourceText = snippet
        // Source lines may include unrelated credentials or comments.
        if (item.check_id.endsWith('javascript.interpolated-sql') && !/password|passwd|pwd|secret|credential|token|key|:\/\/|\/\/|\/\*|#|[a-z0-9+/=_-]{24}/i.test(snippet)) item.snippet = snippet.slice(0, 600)
      }
      return parseFindings(tool, data)
    }
    case 'gitleaks': {
      if (context.inventory?.git && !sha.test(context.revision)) throw new Error('Invalid Gitleaks snapshot revision')
      const rows = []
      const checkout = join(directory, 'checkout')
      for (const mode of context.inventory?.git ? ['dir', 'git'] : ['dir']) {
        const cwd = mode === 'git' ? join(directory, 'checkout') : snapshot
        const file = join(directory, mode + '.json')
        await rm(file, { force: true })
        const { code } = await run('gitleaks', [mode, '--config', join(assets, 'gitleaks.toml'),
          '--redact=100', '--no-banner', '--exit-code=23', '--report-format=json', '--report-path=' + file,
          ...(mode === 'git' ? ['--log-opts=' + context.revision, '--gitleaks-ignore-path=' + directory] : []), '.'],
        cwd, signal, [0, 23], { withCode: true, home: directory })
        const info = await lstat(file).catch(() => null)
        if (!info?.isFile() || !info.size || info.size > maxOutput) throw new Error('Invalid or missing Gitleaks report')
        const data = parseLeakReport(await readFile(file, 'utf8'), code)
        if (data.length > 400) throw new Error('Scanner exceeded the 400-finding storage limit')
        for (const row of data) {
          if (mode === 'git') {
            if (!sha.test(row?.Commit)) throw new Error('Invalid Gitleaks history commit')
            rows.push({ ...row, exposure: 'history' })
          } else {
            row.exposure = 'current'
            row.Commit = context.revision
            if (context.revision) {
              // Match by introducing commit and original line without reading secret values from the report.
              const path = relative(snapshot, resolve(snapshot, row.File))
              if (!path || path.startsWith('..' + sep) || isAbsolute(path) || !Number.isSafeInteger(row.StartLine) || row.StartLine < 1) throw new Error('Invalid Gitleaks location')
              row.File = path
              const blame = await run('git', ['--literal-pathspecs', 'blame', '--porcelain', '-L', row.StartLine + ',+1', context.revision, '--', path], checkout, signal)
              const [commit, line] = blame.split(' ', 2)
              if (!sha.test(commit)) throw new Error('Invalid Git blame result')
              row.Commit = commit
              row.originLine = Number(line)
            }
            rows.push(row)
          }
        }
      }
      return parseFindings(tool, rows)
    }
    case 'trivy': {
      const checks = []
      if (!context.inventory || context.inventory.manifests.length) checks.push('vuln')
      if (!context.inventory || context.inventory.infrastructure.length) checks.push('misconfig')
      if (!checks.length) throw new Error('Trivy has no supported inputs')
      output = await run('trivy', ['fs', '--scanners', checks.join(','), '--format', 'json', '--offline-scan', '--disable-telemetry', '--skip-version-check', '--quiet', '.'], snapshot, signal)
      break
    }
    case 'image':
    case 'scout': {
      if (tool === 'scout' && !optionalScannerOptions().scout) throw new Error('Docker Scout is disabled. Set SCOUT_ENABLED=true in the worker environment.')
      const archive = context.imagePath ?? await findImageArchive(repositoryId, snapshot)
      const info = await lstat(archive).catch((error) => {
        if (error.code !== 'ENOENT') throw error
        return null
      })
      if (!info?.isFile() || !info.size) throw new Error('Place a nonempty Docker image archive named image.tar in the repository’s archive folder or at its source root.')
      if (info.size > 256 * 1024 * 1024) throw new Error('Scanner image archive exceeds 256 MiB')
      const isolated = join(directory, 'image.tar')
      if (archive !== isolated) await cp(archive, isolated)
      if (!(await lstat(isolated)).isFile()) throw new Error('Invalid image archive')
      if (tool === 'image') {
        output = await run('trivy', ['image', '--input', isolated, '--scanners', 'vuln', '--format', 'json', '--offline-scan', '--disable-telemetry', '--skip-version-check', '--quiet'], snapshot, signal)
      } else {
        await run('docker-scout', ['cves', '--format', 'sarif', '--output', report, `archive://${isolated}`], snapshot, signal, [0], {
          label: 'Docker Scout', timeout: 180_000, env: {
            HOME: directory,
            DOCKER_SCOUT_HUB_USER: process.env.DOCKER_SCOUT_HUB_USER,
            DOCKER_SCOUT_HUB_PASSWORD: process.env.DOCKER_SCOUT_HUB_PASSWORD,
          },
        })
        const info = await lstat(report).catch(() => null)
        if (!info?.isFile() || info.size > maxOutput) throw new Error('Docker Scout output is missing or exceeds the size limit.')
        output = await readFile(report, 'utf8')
      }
      break
    }
    case 'sonarqube': {
      const result = await runSonarQube({
        source: context.repositorySource, revision: context.revision, signal, progress: context.progress,
      })
      return { findings: parseFindings(tool, result), qualityGate: result.qualityGate, analysisId: result.analysisId, analyzedRevision: result.analyzedRevision }
    }
    case 'sbom': {
      output = await run('trivy', ['fs', '--format', 'cyclonedx', '--offline-scan', '--disable-telemetry', '--skip-version-check', '--quiet', '.'], snapshot, signal)
      return parseSbom(output)
    }
    default:
      throw new Error('Unknown scanner')
  }
  const data = JSON.parse(output)
  if (tool === 'trivy') {
    const targets = data?.Results
    if (!Array.isArray(targets) || !targets.length ||
        (context.inventory?.manifests.length && !targets.some(target => target.Class === 'lang-pkgs')) ||
        (context.inventory?.infrastructure.length && !targets.some(target => target.Class === 'config'))) {
      throw new Error('Trivy could not analyze all required input types. Check dependency lockfiles and configuration support.')
    }
  }
  return parseFindings(tool, data)
}

export function parseLeakReport(output, code) {
  let data
  try { data = JSON.parse(output) } catch { throw new Error('Invalid Gitleaks JSON report') }
  if (!Array.isArray(data) || code !== (data.length ? 23 : 0)) throw new Error('Invalid Gitleaks exit code and report combination')
  return data
}

export function parseSbom(output) {
  if (Buffer.byteLength(output) > 4 * 1024 * 1024) throw new Error('Invalid or oversized SBOM')
  const sbom = JSON.parse(output)
  if (sbom?.bomFormat !== 'CycloneDX' || !/^1\.\d+$/.test(sbom.specVersion) ||
      !Number.isSafeInteger(sbom.version) || sbom.version < 1 ||
      !Array.isArray(sbom.components) || !sbom.components.length || sbom.components.some(item =>
        typeof item?.name !== 'string' || !item.name.trim() || typeof item.type !== 'string' || !item.type) ||
      (sbom.dependencies !== undefined && (!Array.isArray(sbom.dependencies) || sbom.dependencies.some(item =>
        !item?.ref || (item.dependsOn !== undefined && (!Array.isArray(item.dependsOn) || item.dependsOn.some(ref => typeof ref !== 'string'))))))) {
    throw new Error('Invalid CycloneDX SBOM or missing dependency inventory')
  }
  return sbom
}
