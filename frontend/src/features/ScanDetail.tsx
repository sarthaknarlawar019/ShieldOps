import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Search } from 'lucide-react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api, exposureLabels, labels, scanActive, shortDate, type Finding, type Repository, type Scan, type ScanDetails } from '../api'
import { Badge, Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

function location(finding: Finding) {
  if (!finding.line) return finding.path ? finding.path + ' (line unavailable)' : 'Location unavailable'
  return (finding.path || 'File unavailable') + ':' + finding.line + (finding.endLine ? '-' + finding.endLine : finding.column ? ':' + finding.column : '')
}

function codeDiff(original: string, proposed: string) {
  const before = original.split('\n')
  const after = proposed.split('\n')
  let start = 0
  while (start < Math.min(before.length, after.length) && before[start] === after[start]) start++
  let end = 0
  while (end < Math.min(before.length, after.length) - start && before[before.length - end - 1] === after[after.length - end - 1]) end++
  return [...before.slice(start, before.length - end).map((line) => `− ${line}`), ...after.slice(start, after.length - end).map((line) => `+ ${line}`)].join('\n')
}

const secretReasons = {
  approve: ['Revoke or rotate the credential and remove it from source control'],
  accept: ['Credential is a non-production value', 'Credential is already revoked', 'Rotation is scheduled before expiry'],
}

export function FindingReview({ scan, finding }: { scan: Pick<ScanDetails, '_id' | 'reviews'> & Partial<Pick<ScanDetails, 'repository'>>; finding: Finding }) {
  const client = useQueryClient()
  const [action, setAction] = useState('approve')
  const [original, setOriginal] = useState('')
  const [proposed, setProposed] = useState('')
  const [note, setNote] = useState('')
  const [expiry, setExpiry] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const review = useMutation({ mutationFn: () => api(`/scans/${scan._id}/findings/${finding.fingerprint}/review`, 'PUT', action === 'accept' ? {
    action, note, expires: new Date(expiry).toISOString(),
  } : { action, note, original, proposed }), onSuccess: async () => { setConfirmed(false); await client.invalidateQueries({ queryKey: ['current'] }); await client.invalidateQueries({ queryKey: ['scan'] }); await client.invalidateQueries({ queryKey: ['overview'] }); await client.invalidateQueries({ queryKey: ['secrets'] }) } })
  const verify = useMutation({
    mutationFn: () => api(`/scans/${scan._id}/findings/${finding.fingerprint}/review`, 'PUT', { action: 'verify' }),
    onSuccess: () => client.invalidateQueries({ predicate: (query) => ['overview', 'scan', 'current', 'secrets'].includes(String(query.queryKey[0])) }),
  })
  const triage = useMutation({
    mutationFn: (decision: string) => api(`/scans/${scan._id}/findings/${finding.fingerprint}/review`, 'PUT', { action: 'triage', decision }),
    onSuccess: () => client.invalidateQueries({ predicate: (query) => ['scan', 'current', 'secrets'].includes(String(query.queryKey[0])) }),
  })
  const secret = finding.scanner === 'gitleaks'
  const pendingCode = action === 'approve' && finding.category !== 'secret'
  const saved = scan.reviews.filter((item) => item.fingerprint === finding.fingerprint)
  const decision = saved.find((item) => item.action === 'triage')
  const closed = decision?.decision === 'closed'
  return <Panel title={finding.rule || finding.title} description={finding.title !== finding.rule ? finding.title : undefined} action={<Badge>{finding.severity}</Badge>}>
    <div className="finding-details"><dl>{scan.repository && <div><dt>Repository</dt><dd>{scan.repository.name}</dd></div>}<div><dt>File</dt><dd>{location(finding)}</dd></div><div><dt>Finding ID</dt><dd className="fingerprint">{finding.fingerprint}</dd></div><div><dt>Scanner</dt><dd>{labels[finding.scanner] || finding.scanner}</dd></div><div><dt>CVSS v3</dt><dd>{finding.score ?? 'Unavailable'}</dd></div></dl>
    {finding.scannedRevision && <p>Last scanned commit <code className="fingerprint">{finding.scannedRevision}</code></p>}
    {finding.exposure && <div><Badge>{exposureLabels[finding.exposure]}</Badge> {finding.commit && <code className="fingerprint">{finding.commit}</code>}</div>}
    {finding.removedFromSource && <p>Removed from the scanned source. Credential rotation still requires review.</p>}
    {finding.evidence && <p>{finding.evidence}</p>}{finding.snippet && <pre>{finding.snippet}</pre>}
    {finding.explanation && <p>{finding.explanation}</p>}
    {finding.remediation && <p><strong>Suggested fix</strong> {finding.remediation}</p>}
    {finding.example && <details><summary>Example for drivers with ? placeholders</summary><pre>{finding.example}</pre></details>}
    {finding.packageName && <p>Package {finding.packageName} · Installed {finding.installedVersion}{finding.fixedVersion && ` · Fixed in ${finding.fixedVersion}`}</p>}
    {!!finding.alsoReportedBy?.length && <p>Also reported by {finding.alsoReportedBy.map((source) => source === 'image' ? 'Trivy image scanning' : labels[source] || source).join(', ')}.</p>}
    <p>Review is {closed ? 'closed' : 'open'}. Closing finishes triage only. It leaves the finding and verification unchanged.</p>
    {decision && <p>{decision.reviewer} marked it {decision.decision} on {new Date(decision.updatedAt || '').toLocaleString()}</p>}
    <Button type="button" variant="secondary" disabled={triage.isPending} onClick={() => triage.mutate(closed ? 'open' : 'closed')}>{closed ? 'Reopen review' : 'Close review'}</Button>
    <ErrorMessage error={triage.error} />
    {saved.filter((item) => item.action !== 'triage').map((item) => <div className="saved-review" key={item.action}><Badge>{item.verifiedScan && finding.state === 'fixed' ? 'verified by rescan' : item.action === 'approve' ? 'Pending verification' : new Date(item.expires || '') > new Date() ? 'accepted' : 'expired'}</Badge><span>{item.note}{item.expires ? ` · Expires ${shortDate(item.expires)}` : ''}</span>{item.verifiedScan && finding.state === 'fixed' && <Link to={`/scans/${item.verifiedScan}`}>Verification scan</Link>}{item.action === 'approve' && item.original !== item.proposed && <details><summary>Saved code diff</summary><pre>{codeDiff(item.original || '', item.proposed || '')}</pre></details>}</div>)}
    {finding.state === 'fixed' && !saved.some((item) => item.action === 'approve') && <Button type="button" disabled={verify.isPending} onClick={() => verify.mutate()}>Request verification on next rescan</Button>}
    {finding.state === 'fixed' && !saved.some((item) => item.verifiedScan) && <p>Request verification, then run {labels[finding.scanner]} again. A successful result without this finding verifies the fix.</p>}
    <ErrorMessage error={verify.error} />
    {finding.state !== 'fixed' && <form className="review-form" onSubmit={(event) => { event.preventDefault(); review.mutate() }}>
      <label>Review action<select value={action} onChange={(event) => { setAction(event.target.value); if (secret) setNote(''); setConfirmed(false); review.reset() }}><option value="approve">Approve remediation</option><option value="accept">Accept risk until expiry</option></select></label>
      <label>{action === 'accept' ? 'Risk justification' : 'Remediation plan'}{secret
        ? <select required value={note} onChange={(event) => { setNote(event.target.value); setConfirmed(false) }}><option value="">Select a reason</option>{secretReasons[action === 'accept' ? 'accept' : 'approve'].map((reason) => <option key={reason}>{reason}</option>)}</select>
        : <textarea required maxLength={2000} value={note} onChange={(event) => { setNote(event.target.value); setConfirmed(false) }} />}
      </label>
      {action === 'accept' ? <label>Expiration<input type="datetime-local" value={expiry} min={new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16)} onChange={(event) => setExpiry(event.target.value)} required /></label> : <>
        {pendingCode && <><div className="diff-fields"><label>Original code<textarea maxLength={6000} value={original} onChange={(event) => { setOriginal(event.target.value); setConfirmed(false) }} /></label><label>Proposed code<textarea maxLength={6000} value={proposed} onChange={(event) => { setProposed(event.target.value); setConfirmed(false) }} /></label></div>{original !== proposed && <pre aria-label="Code diff">{codeDiff(original, proposed)}</pre>}</>}
        <label className="confirm"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} required /> I approve this proposal for a developer to apply and rescan.</label>
      </>}
      <Button type="submit" disabled={review.isPending || (action === 'approve' && (!confirmed || (pendingCode && original === proposed)))}>{action === 'accept' ? 'Accept risk' : 'Record approval'}</Button><ErrorMessage error={review.error} />
    </form>}
    </div>
  </Panel>
}

function Findings({ scan, category }: { scan: Pick<ScanDetails, '_id' | 'reviews' | 'findings' | 'repository'>; category?: string }) {
  const [search, setSearch] = useState('')
  const [params] = useSearchParams()
  const [selected, setSelected] = useState(params.get('finding') || '')
  const [page, setPage] = useState(0)
  const [scope, setScope] = useState('all')
  const historical = (item: Finding) => item.exposure === 'history' || item.exposure === 'prior'
  const historyCount = scan.findings.filter(historical).length
  const [onlyOpen, setOnlyOpen] = useState(false)
  const filtered = scan.findings.filter((finding) => (scope === 'all' || (scope === 'historical' ? historical(finding) : !historical(finding))) && (!onlyOpen || finding.state !== 'fixed') && (!category || category.split(',').includes(finding.category)) &&
    [finding.title, finding.path, finding.rule, finding.severity, finding.state, finding.removedFromSource ? 'Removed from source' : '', finding.commit, finding.exposure && exposureLabels[finding.exposure], finding.fingerprint].some((value) => value?.toLowerCase().includes(search.trim().toLowerCase())))
  const finding = scan.findings.find((item) => item.fingerprint === selected)
  const pages = Math.ceil(filtered.length / 25)
  const currentPage = Math.min(page, Math.max(0, pages - 1))
  return <>
    {historyCount > 0 && <label>Finding scope<select value={scope} onChange={event => { setScope(event.target.value); setSelected(''); setPage(0) }}>
      <option value="all">All findings</option>
      <option value="source">Exclude historical credentials</option>
      <option value="historical">Historical credentials ({historyCount})</option>
    </select></label>}
    <label className="confirm"><input type="checkbox" checked={onlyOpen} onChange={(event) => { setOnlyOpen(event.target.checked); setSelected(''); setPage(0) }} /> Show unresolved findings only</label>
    <Panel title="Findings"  description={`${filtered.length} matching observations`} action={<div className="search-field"><Search size={16} /><input aria-label="Filter findings" placeholder="Filter findings" value={search} onChange={(event) => { setSearch(event.target.value); setPage(0); setSelected('') }} /></div>}>
      {filtered.length ? <><DataTable columns={['Finding', 'Severity', 'Location', 'Lifecycle', 'Verification', 'Review status', 'Details']}>
        {filtered.slice(currentPage * 25, (currentPage + 1) * 25).map((item) => <tr key={item.fingerprint}><td><strong>{item.title}</strong><small>{labels[item.scanner]} · {item.rule}</small>{item.exposure && <Badge>{exposureLabels[item.exposure]}</Badge>}</td><td><Badge>{item.severity}</Badge></td><td>{location(item)}</td><td><Badge>{item.state === 'fixed' ? 'Fixed' : item.removedFromSource ? 'Removed from source' : 'Open / ' + item.state}</Badge></td>
          <td>{item.state === 'fixed' && scan.reviews.some((review) => review.fingerprint === item.fingerprint && review.verifiedScan) ? 'Verified' : scan.reviews.some((review) => review.fingerprint === item.fingerprint && review.action === 'approve' && !review.verifiedScan) ? 'Pending verification' : '-'}</td>
          <td>{scan.reviews.find((review) => review.fingerprint === item.fingerprint && review.action === 'triage')?.decision || 'open'}</td><td><button className="text-button" aria-pressed={selected === item.fingerprint} onClick={() => setSelected(selected === item.fingerprint ? '' : item.fingerprint)}>{selected === item.fingerprint ? 'Hide' : 'View'}</button></td></tr>)}
      </DataTable>{pages > 1 && <div className="pagination"><Button variant="secondary" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</Button><span>Page {currentPage + 1} of {pages}</span><Button variant="secondary" disabled={currentPage + 1 === pages} onClick={() => setPage(currentPage + 1)}>Next</Button></div>}</> : <Empty title="No matching findings" />}
    </Panel>
    {finding && <FindingReview key={finding.fingerprint} scan={{ ...scan, _id: finding.scanId || scan._id }} finding={finding} />}
  </>
}

export default function ScanDetail({ section, category }: { section?: string; category?: string }) {
  const route = useParams()
  const [params] = useSearchParams()
  const [repository, setRepository] = useState(params.get('repository') || '')
  const repos = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories'), enabled: !!section })
  const scope = repository || repos.data?.[0]?._id
  const [selected, setSelected] = useState('')
  const client = useQueryClient()
  const current = useQuery({ queryKey: ['current', scope], queryFn: () => api<Pick<ScanDetails, 'findings' | 'reviews' | 'repository'>>(`/repositories/${scope}/findings`), enabled: !!section && !!scope && !selected })
  const scans = useQuery({ queryKey: ['scans', scope], queryFn: () => api<Scan[]>(`/scans?repository=${scope}`), enabled: !!section && !!scope })
  const available = (scans.data || []).filter((scan) => ['completed', 'partial'].includes(scan.status))
  const id = route.id || selected
  const scan = useQuery({ queryKey: ['scan', id], queryFn: () => api<ScanDetails>(`/scans/${id}`), enabled: Boolean(id), refetchInterval: (query) => query.state.data && scanActive(query.state.data) ? 1800 : false })
  const cancel = useMutation({ mutationFn: () => api(`/scans/${id}/cancel`, 'POST', {}), onSuccess: async () => { await client.invalidateQueries({ queryKey: ['scans'] }); await client.invalidateQueries({ queryKey: ['scan', id] }) } })
  const data = scan.data
  const changes = data?.inventory?.changes
  const exposure = data?.assessment.exposure
  const leaks = data?.assessment.summary.find(item => item.tool === 'gitleaks')
  return <>
    <PageHeader title={section || data?.repository.name || 'Scan details'} description={section ? 'Current findings use each scanner\'s latest successful result. Choose a scan for historical observations.' : data ? `${data.inventory?.source || data.repository.source} · ${new Date(data.inventory?.scannedAt || data.createdAt).toLocaleString()}` : 'View scanner progress and security results.'}>
      {!section && data && scanActive(data) ? <Button variant="secondary" disabled={cancel.isPending} onClick={() => cancel.mutate()}>Cancel scan</Button> : !section ? <Link className="button secondary" to={data ? '/scans?repository=' + data.repository._id : '/scans'}>Scan history</Link> : null}
    </PageHeader>
    <ErrorMessage error={current.error || repos.error || scan.error || scans.error || cancel.error} />
    {section && <div className="view-picker"><label>Repository<select value={scope || ''} onChange={(event) => { setRepository(event.target.value); setSelected('') }}>{repos.data?.map((repo) => <option value={repo._id} key={repo._id}>{repo.name}</option>)}</select></label></div>}
    {section && !scope && !repos.isPending && <Empty title="No repositories" />}
    {section && scope && (scans.isPending ? <Loading /> : available.length > 0 && <div className="view-picker"><label>Scan<select value={id} onChange={(event) => setSelected(event.target.value)}><option value="">Current findings</option>{available.map((item) => <option value={item._id} key={item._id}>{shortDate(item.createdAt)} · {item.revision?.slice(0, 12) || item._id.slice(-8)} · {item.status}</option>)}</select></label></div>)}
    {section && (repos.isPending || (scope && !id && current.isPending)) && <Loading />}
    {section && !id && current.data && <Findings key={scope} scan={{ ...current.data, _id: '' }} category={category} />}
    {!id && !scans.isPending && !available.length && !current.isPending && !current.error && !current.data && <Empty title="No completed scans"><Link to="/scans">Open Scan center</Link></Empty>}
    {id && scan.isPending && <Loading />}
    {data && <>
      {data.inventory && !section && <Panel title="Source snapshot" description={data.revision ? `${data.inventory.branch || 'Git revision'} · ${data.revision}` : 'Local source folder'}><div className="panel-inset">
        {changes && <>
          <p><Badge>{changes.relation}</Badge> {changes.previousRevision ? <>Previous scan · {changes.previousBranch || 'Detached'} · <code>{changes.previousRevision}</code></> : 'First Git baseline'}</p>
          {changes.previousRevision && <p>{changes.sourceChanged === undefined ? 'Source comparison unavailable' : changes.sourceChanged ? 'Git tree changed' : 'Same Git tree'}{changes.ahead !== undefined && ` · ${changes.ahead} new commits · ${changes.behind} behind · ${changes.fileCount} changed files`}</p>}
          {changes.relation === 'unknown' && <p>The previous commit or its comparison was unavailable in this checkout.</p>}
          {!!changes.commits?.length && <details><summary>New commits (showing {changes.commits.length} of {changes.ahead})</summary>{changes.commits.map(hash => <p key={hash}><code>{hash}</code></p>)}</details>}
          {!!changes.files?.length && <details><summary>Changed files (showing {changes.files.length} of {changes.fileCount})</summary>{changes.files.map(file => <p key={file.path}><Badge>{file.status}</Badge> {file.from && file.from + ' → '}{file.path}</p>)}</details>}
        </>}
        <p>Languages · {data.inventory.languages.join(', ') || 'Undetected'}</p><p>Frameworks · {data.inventory.frameworks.join(', ') || 'Undetected'}</p></div></Panel>}
      <Panel title="Deployment readiness" action={<Badge>{data.assessment.readiness}</Badge>} description={`Policy threshold · ${data.repository.threshold} and above`}>
        <div className="panel-inset">{data.assessment.reasons.map((reason) => <p key={reason}>{reason}</p>)}{exposure && leaks && ['FINDINGS', 'PASSED'].includes(leaks.status) && <p>
            {exposure.unknown ? 'Rescan to classify legacy credentials' : exposure.current ? `Current source · ${exposure.current} credential findings` : 'No secrets detected in the scanned source'}
            {' · '}Historical credentials {exposure.historical}{exposure.removed > 0 && ` · Removed from source ${exposure.removed}`}
          </p>}
          <p>{!!exposure?.historical && 'Excluding historical credentials · '}{Object.entries(data.assessment.counts).map(([severity, count]) => severity + ' ' + count).join(' / ')}</p>
          {['completed', 'partial'].includes(data.status) && <p>New {data.findings.filter(item => item.state === 'new').length} · Resolved {data.findings.filter(item => item.newlyResolved).length} · Unchanged {data.findings.filter(item => item.state === 'unchanged').length} · Reopened {data.findings.filter(item => item.state === 'reopened').length}</p>}</div>
      </Panel>
      <Panel title={section ? data.repository.name : 'Scanner coverage'} description={`${data.progress}% processed · Policy gate ${data.assessment.gate}`} action={<Badge>{data.status}</Badge>}>
        {data.error && <div className="panel-inset"><ErrorMessage error={new Error(data.error)} /></div>}
        <DataTable columns={['Scanner', 'Status', 'Observations / details']}>
          {data.assessment.summary.map(({ tool, level, status, reason }) => { const result = data.results.find((item) => item.tool === tool); return <tr key={tool}><td>{labels[tool] || tool}<small>{level}</small></td><td><Badge>{status}</Badge></td><td>
            {status === 'FAILED' && result?.status !== 'FAILED' && result?.status !== 'failed' ? reason : result?.error || result?.phase?.replaceAll('_', ' ') || (tool === 'sbom' && result?.count !== undefined ? result.count + ' components' : result?.count ?? reason ?? '—')}
            {tool === 'gitleaks' && exposure && ['FINDINGS', 'PASSED'].includes(status) && <small>{exposure.unknown ? 'Scope unavailable' : `${exposure.current} current · ${exposure.historical} historical`}</small>}
            {result?.qualityGate && <p>SonarQube quality gate · {result.qualityGate}</p>}
          </td></tr> })}
        </DataTable>
      </Panel>
      {['completed', 'partial'].includes(data.status) && <Findings key={`${data._id}-${section || 'all'}`} scan={data} category={category} />}
    </>}
  </>
}
