import { sonarSettings } from './optional-scanners.js'

const maxIssues = 400
const pageSize = 100

export async function runSonarQube({ source, revision, signal, progress, send = fetch }) {
  const { base, token, project } = sonarSettings(source)
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(300_000)])
  async function api(path, query) {
    const url = new URL(path, base)
    url.search = new URLSearchParams(query).toString()
    let response
    try {
      response = await send(url, {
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

  await progress?.('importing')
  const { component } = await api('api/components/show', { component: project })
  if (component?.key !== project) throw new Error('SonarQube returned a different shared project.')
  const { analyses } = await api('api/project_analyses/search', { project, ps: '1' })
  const latest = analyses?.[0]
  if (!latest?.key) throw new Error('SonarQube shared project has no published analysis.')
  const analysisId = latest.key
  if (revision && latest.revision && latest.revision !== revision) throw new Error('SonarQube latest shared analysis covers another revision.')

  async function verifyLatest() {
    const { analyses } = await api('api/project_analyses/search', { project, ps: '1' })
    if (analyses?.[0]?.key !== analysisId) throw new Error('SonarQube project changed during import. Retry the import.')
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
  return { issues, project, qualityGate, analysisId, analyzedRevision: latest.revision }
}
