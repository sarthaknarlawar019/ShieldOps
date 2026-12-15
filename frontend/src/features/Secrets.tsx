import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { api, exposureLabels, scanActive, shortDate, type Finding, type Repository, type Review, type Scan } from '../api'
import { Badge, Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'
import { FindingReview } from './ScanDetail'

const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
const statuses = ['open', 'resolved', 'accepted', 'reopened', 'removed']
const statusLabel = (status: string) => status === 'removed' ? 'Removed from source' : status
type SecretRow = Finding & { status: string; firstDetected: string | null }
interface SecretResults {
  status: string; scannerStatus?: string; observations?: number; error?: string; progress: number
  counts: { total: number; exposure?: Record<string, number>; severity: Record<string, number>; status: Record<string, number> } | null
  findings: SecretRow[]; page: number; pages: number; matches: number
}
interface SecretDetail {
  finding: Finding; reviews: Review[]; history: { _id: string; createdAt: string; state: string; exposure?: Finding["exposure"] }[]
}
interface Coverage {
  scans: Scan[]; coverage: { repositories: number; covered: number }
}
const displayDate = (value: string | null) => value ? shortDate(value) : 'Unavailable'

function SecretFindingDetails({ scan, row }: { scan: string; row: SecretRow }) {
  const detail = useQuery({ queryKey: ['secrets', 'finding', scan, row.fingerprint], queryFn: () => api<SecretDetail>(`/secrets/${scan}/${row.fingerprint}`) })
  const data = detail.data
  return <>
    <ErrorMessage error={detail.error} />
    {detail.isPending && <Loading />}
    {data && <>
      <Panel title="Exposure details">
        <div className="finding-details">
          <dl>
            <div><dt>Commit</dt><dd className="fingerprint">{row.commit || 'Unavailable from this scan'}</dd></div>
            <div><dt>First detected</dt><dd>{displayDate(row.firstDetected)}</dd></div>
            <div><dt>Status</dt><dd><Badge>{statusLabel(row.status)}</Badge></dd></div>
            <div><dt>Verification</dt><dd>{row.state === 'fixed' && data.reviews.some((review) => review.verifiedScan) ? 'Verified by rescan' : 'Awaiting verification'}</dd></div>
          </dl>
          <p>Check permissions and rotation status with the credential provider.</p>
          <p>Removing the current file does not remove earlier copies from Git. Rotate the credential first and coordinate any history cleanup with the repository owner.</p>
          <h3>Lifecycle history</h3>
          {data.history.length ? <ul>{data.history.map((entry) => <li key={entry._id}><Link to={`/scans/${entry._id}`}>{shortDate(entry.createdAt)}</Link> · {entry.state === 'fixed' ? 'resolved' : statusLabel(entry.state)}{entry.exposure && entry.state !== 'fixed' && ' · ' + exposureLabels[entry.exposure]}</li>)}</ul> : <p>No lifecycle transitions were recorded.</p>}
        </div>
      </Panel>
      <FindingReview scan={{ _id: scan, reviews: data.reviews }} finding={data.finding} />
    </>}
  </>
}

function ScanSecrets({ scan }: { scan: string }) {
  const [search, setSearch] = useState('')
  const [paramsFromRoute] = useSearchParams()
  const [exposure, setExposure] = useState(paramsFromRoute.get('exposure') === 'historical' ? 'historical' : 'current')
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [sort, setSort] = useState('severity')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<SecretRow | null>(null)
  const params = new URLSearchParams({ search, exposure, sort, page: String(page) })
  if (severity) params.set('severity', severity)
  if (status) params.set('status', status)
  const query = useQuery({
    queryKey: ['secrets', 'scan', scan, params.toString()],
    queryFn: () => api<SecretResults>(`/secrets/${scan}?${params}`),
    placeholderData: (previous, previousQuery) => {
      const previousParams = new URLSearchParams(String(previousQuery?.queryKey[3]))
      return previousParams.get('exposure') === exposure ? previous : undefined
    },
    refetchInterval: (query) => query.state.data && scanActive(query.state.data) ? 2000 : false,
  })
  function resetSelection() { setPage(1); setSelected(null) }
  const data = query.data
  const counts = data?.counts
  const finding = selected && data?.findings.find((row) => row.fingerprint === selected.fingerprint)
  return <>
    <ErrorMessage error={query.error} />
    {query.isPending && <Loading />}
    {data && <Panel title="Scan status" description={`Gitleaks · ${data.scannerStatus || (scanActive(data) ? 'pending' : 'unavailable')}`} action={<Badge>{data.status}</Badge>}>
      <div className="panel-inset">
        {data.error && <ErrorMessage error={new Error(data.error)} />}
        {scanActive(data) && <p>{data.progress}% of the scan processed. Findings appear when the scan finishes.</p>}
        {data.status === 'partial' && <p>Some scanners failed. Gitleaks results are shown when its run completed.</p>}
        {data.status === 'failed' && !data.error && <p>The scan failed.</p>}
        {data.status === 'canceled' && <p>The scan was canceled.</p>}
        {counts && data.observations === 0 && <p>Gitleaks completed with zero observations in the scanned scope.</p>}
        {counts?.exposure && <p>Current source {counts.exposure.current} · History only {counts.exposure.history} · Prior evidence {counts.exposure.prior} · Unclassified {counts.exposure.unknown}</p>}
      </div>
    </Panel>}
    {data && counts && <>
      <Panel title="Findings overview">
        <div className="view-picker"><label>Exposure<select value={exposure} onChange={event => { setExposure(event.target.value); resetSelection() }}>
          <option value="current">Current source</option><option value="historical">Git history and prior evidence</option><option value="all">All findings</option>
        </select></label></div>
        {!!counts.exposure?.unknown && <p className="panel-inset">This scan includes unclassified results. Rescan to determine where they were detected.</p>}
        <dl className="secret-counts">
          <div><dt>Total findings</dt><dd>{counts.total}</dd></div>
          {severities.map((item) => <div key={item}><dt><Badge>{item}</Badge></dt><dd>{counts.severity[item]}</dd></div>)}
          {statuses.map((item) => <div key={item}><dt><Badge>{statusLabel(item)}</Badge></dt><dd>{counts.status[item]}</dd></div>)}
        </dl>
      </Panel>
      <Panel title="Gitleaks findings" description={`${data.matches} matching findings`}>
        <div className="inline-form">
          <label>Search<input type="search" placeholder="Rule, scope, file, commit, or ID" maxLength={150} value={search} onChange={(event) => { setSearch(event.target.value); resetSelection() }} /></label>
          <label>Severity<select value={severity} onChange={(event) => { setSeverity(event.target.value); resetSelection() }}><option value="">All severities</option>{severities.map((item) => <option key={item}>{item}</option>)}</select></label>
          <label>Status<select value={status} onChange={(event) => { setStatus(event.target.value); resetSelection() }}><option value="">All statuses</option>{statuses.map((item) => <option key={item} value={item}>{statusLabel(item)}</option>)}</select></label>
          <label>Sort by<select value={sort} onChange={(event) => { setSort(event.target.value); resetSelection() }}><option value="severity">Severity</option><option value="firstDetected">First detected, newest first</option><option value="file">File and line</option><option value="status">Status</option></select></label>
        </div>
        {data.findings.length ? <DataTable columns={['Finding ID', 'Rule ID', 'Exposure', 'Severity', 'File and line', 'Commit', 'First detected', 'Status', 'Details']}>
          {data.findings.map((item) => <tr key={item.fingerprint}>
            <td><code title={item.fingerprint}>{item.fingerprint.slice(0, 12)}</code></td><td>{item.rule}</td><td><Badge>{exposureLabels[item.exposure || 'unknown']}</Badge><small>{item.removedFromSource ? 'Removed from source' : item.state}</small></td><td><Badge>{item.severity}</Badge></td>
            <td>{item.path || 'Unavailable'}{item.line ? `:${item.line}` : ''}</td><td>{item.commit ? <code title={item.commit}>{item.commit.slice(0, 12)}</code> : 'Unavailable'}</td><td>{displayDate(item.firstDetected)}</td>
            <td><Badge>{statusLabel(item.status)}</Badge></td><td><button className="text-button" aria-pressed={selected?.fingerprint === item.fingerprint} onClick={() => setSelected(selected?.fingerprint === item.fingerprint ? null : item)}>{selected?.fingerprint === item.fingerprint ? 'Close' : 'View'}</button></td>
          </tr>)}
        </DataTable> : <Empty title={counts.total ? 'No findings match these filters' : exposure === 'current' ? counts.exposure?.unknown ? 'Rescan to classify legacy findings' : 'No secrets detected in the scanned source' : 'No findings in this scope'} />}
        {data.pages > 1 && <div className="pagination"><Button variant="secondary" disabled={data.page === 1} onClick={() => { setPage(data.page - 1); setSelected(null) }}>Previous</Button><span>Page {data.page} of {data.pages}</span><Button variant="secondary" disabled={data.page === data.pages} onClick={() => { setPage(data.page + 1); setSelected(null) }}>Next</Button></div>}
      </Panel>
      {finding && <SecretFindingDetails key={finding.fingerprint} scan={scan} row={finding} />}
    </>}
  </>
}

export default function Secrets() {
  const [params] = useSearchParams()
  const [repository, setRepository] = useState(params.get('repository') || '')
  const [scan, setScan] = useState('')
  const repositories = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories') })
  const scopes = useQuery({
    queryKey: ['secrets', 'scans', repository],
    queryFn: () => api<Coverage>(`/secrets${repository ? `?repository=${repository}` : ''}`),
    refetchInterval: (query) => query.state.data?.scans.some(scanActive) ? 2500 : false,
  })
  const coverage = scopes.data?.coverage
  const latest = scopes.data?.scans[0]
  const currentScan = scopes.data?.scans.some((item) => item._id === scan) ? scan : scopes.data?.scans[0]?._id || ''
  return <>
    <PageHeader title="Secrets" description="Review Gitleaks findings and verify credential remediation." />
    <ErrorMessage error={repositories.error || scopes.error} />
    <Panel title="Scan coverage" description={coverage ? `${coverage.covered} of ${coverage.repositories} repositories have completed Gitleaks coverage.` : 'Checking repository coverage…'}>
      <div className="inline-form">
        <label>Repository<select value={repository} onChange={(event) => { setRepository(event.target.value); setScan('') }}><option value="">All repositories</option>
          {repositories.data?.map((repo) => <option value={repo._id} key={repo._id}>{repo.name}</option>)}
        </select></label>
        <label>Scan<select value={scan && scan === currentScan ? scan : ''} onChange={(event) => setScan(event.target.value)}><option value="">{latest ? 'Latest scan · ' + (repositories.data?.find(repo => repo._id === latest.repository)?.name || 'Repository') + ' · ' + (latest.revision?.slice(0, 12) || latest._id.slice(-8)) : 'Latest scan'}</option>
          {scopes.data?.scans.map((item) => <option value={item._id} key={item._id}>
            {repositories.data?.find((repo) => repo._id === item.repository)?.name || 'Repository'} · {new Date(item.createdAt).toLocaleString()} · {item.status}{item.revision && ' · ' + item.revision.slice(0, 12)}
          </option>)}
        </select></label>
      </div>
    </Panel>
    {scopes.isPending ? <Loading /> : currentScan ? <ScanSecrets key={currentScan} scan={currentScan} /> : <Empty title="No scan selected">
      {scopes.data?.scans.length ? 'Select a Gitleaks scan to view its status and findings.' : <Link to="/scans">Run a Gitleaks scan</Link>}
    </Empty>}
  </>
}
