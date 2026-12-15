import { readFile, stat, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { sonarSettings } from './optional-scanners.js'

const maxIssues = 400
const pageSize = 100

export async function runSonarQube({ source, snapshot, directory, signal, run, progress }) {
  const { base, token, project } = sonarSettings(source)
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(300_000)])
  const taskFile = join(directory, 'sonar-task.properties')
  const settingsFile = join(directory, 'sonar.properties')
  await writeFile(settingsFile, 'sonar.sources=.\nsonar.scm.disabled=true\n', { mode: 0o600 })

  async function api(path, query) {
    const url = new URL(path, base)
    url.search = new URLSearchParams(query).toString()
    let response
    try {
      response = await fetch(url, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.any([deadline, AbortSignal.timeout(15_000)]),
      })
    } catch {
      throw new Error(deadline.aborted ? 'SonarQube analysis timed out.' : 'SonarQube server could not be reached.')
    }
    if (response.status === 401 || response.status === 403) throw new Error('SonarQube authentication or project access failed.')
    if (!response.ok) throw new Error(`SonarQube API returned HTTP ${response.status}.`)
    try { return await response.json() } catch { throw new Error('SonarQube returned an invalid API response.') }
  }

  await api('api/components/show', { component: project })
  await progress?.('submitting')
  await run('sonar-scanner', [
    `-Dproject.settings=${settingsFile}`, `-Dsonar.projectKey=${project}`,
    `-Dsonar.scanner.metadataFilePath=${taskFile}`,
    `-Dsonar.working.directory=${join(directory, 'sonar-work')}`,
    '-Dsonar.scanner.skipJreProvisioning=true', '-Dsonar.javascript.node.maxspace=512',
    `-Dsonar.nodejs.executable=${process.execPath}`,
  ], snapshot, deadline, [0], {
    timeout: 180_000, label: 'SonarQube scanner',
    env: {
      SONAR_HOST_URL: base.href.replace(/\/$/, ''), SONAR_TOKEN: token, SONAR_USER_HOME: join(directory, 'sonar-cache'),
      JAVA_HOME: process.env.JAVA_HOME, SONAR_SCANNER_JAVA_OPTS: '-Xmx512m',
    },
  })

  const info = await stat(taskFile).catch(() => null)
  if (!info?.isFile() || info.size > 16_384) throw new Error('SonarQube scanner did not return valid task metadata.')
  const taskId = /^ceTaskId=([A-Za-z0-9_-]{1,128})\r?$/m.exec(await readFile(taskFile, 'utf8'))?.[1]
  if (!taskId) throw new Error('SonarQube scanner did not return a task ID.')
  let lastStatus
  let analysisId
  while (!deadline.aborted) {
    const { task } = await api('api/ce/task', { id: taskId })
    if (task?.componentKey !== project) throw new Error('SonarQube returned a task for a different project.')
    if (task.status === 'SUCCESS' && typeof task.analysisId === 'string') {
      analysisId = task.analysisId
      break
    }
    if (!['PENDING', 'IN_PROGRESS'].includes(task.status)) throw new Error('SonarQube background analysis failed or was canceled.')
    if (lastStatus !== task.status) {
      lastStatus = task.status
      await progress?.(task.status.toLowerCase())
    }
    await setTimeout(2000, undefined, { signal: deadline }).catch(() => {})
  }
  if (!analysisId) throw new Error('SonarQube background analysis timed out.')

  await progress?.('importing')
  async function verifyLatest() {
    const { analyses } = await api('api/project_analyses/search', { project, ps: '1' })
    if (analyses?.[0]?.key !== analysisId) throw new Error('SonarQube project changed during import. Retry using a dedicated project.')
  }
  await verifyLatest()
  const [gate, first] = await Promise.all([
    api('api/qualitygates/project_status', { analysisId }),
    api('api/issues/search', { componentKeys: project, resolved: 'false', ps: String(pageSize), p: '1' }),
  ])
  const qualityGate = gate.projectStatus?.status
  if (!['OK', 'ERROR', 'WARN', 'NONE'].includes(qualityGate)) throw new Error('SonarQube did not return a valid quality gate.')
  const total = first.paging?.total
  if (!Number.isInteger(total) || total < 0 || total > maxIssues) {
    throw new Error('SonarQube issue count is invalid or exceeds the 400-finding storage limit.')
  }
  if (!Array.isArray(first.issues)) throw new Error('Invalid SonarQube issues response.')
  const issues = [...first.issues]
  for (let page = 2; page <= Math.ceil(total / pageSize); page++) {
    const next = await api('api/issues/search', { componentKeys: project, resolved: 'false', ps: String(pageSize), p: String(page) })
    if (next.paging?.total !== total || !Array.isArray(next.issues)) throw new Error('SonarQube issues changed during import.')
    issues.push(...next.issues)
  }
  if (issues.length !== total) throw new Error('SonarQube returned an incomplete issue list.')
  await verifyLatest()
  return { issues, project, qualityGate, taskId }
}
