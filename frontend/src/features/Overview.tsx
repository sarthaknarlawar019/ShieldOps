import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, GitFork, Plus, ScanLine, ShieldAlert, ShieldCheck } from 'lucide-react'
import { lazy, Suspense } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, scanActive, type Repository, type Scan } from '../api'
import { Badge, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

const TrendChart = lazy(() => import('./TrendChart'))

interface Summary { historical?: number; repositories: number; scans: number; critical: number; high: number; active: number; verified: number; fixed?: number; pending?: number; trend: { id?: string; repository?: string; date: string; critical: number; high: number }[] }
export default function Overview() {
  const [params, setParams] = useSearchParams()
  const id = params.get('repository')
  const scope = id ? '?repository=' + encodeURIComponent(id) : ''
  const repositories = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories') })
  const scans = useQuery({ queryKey: ['scans', scope], queryFn: () => api<Scan[]>('/scans' + scope), refetchInterval: query => query.state.data?.some(scanActive) ? 2500 : false })
  const summary = useQuery({ queryKey: ['overview', scope, scans.data?.map(scan => scan.status).join(',')], queryFn: () => api<Summary>('/overview' + scope) })
  const metrics: Summary | undefined = summary.data
  const trend = metrics?.trend || []
  const activity = (scans.data || []).slice(0, 5).map((scan) => {
    const repo = repositories.data?.find((repo) => repo._id === scan.repository)
    return { name: repo?.name || 'Repository', source: (repo?.source || '') + (scan.revision ? ' · ' + scan.revision.slice(0, 12) : ''), tools: scan.tools.length, status: scan.status, date: new Date(scan.createdAt).toLocaleString(), id: scan._id }
  })
  const rows = [
    { label: 'Connected repositories', value: metrics?.repositories, detail: 'Registered sources', icon: GitFork, tone: 'teal' },
    { label: 'Total scans', value: metrics?.scans, detail: id ? 'Selected repository' : 'All your repositories', icon: ScanLine, tone: 'blue' },
    { label: 'Critical findings', value: metrics?.critical, detail: 'Latest successful checks', icon: ShieldAlert, tone: 'red' },
    { label: 'High findings', value: metrics?.high, detail: 'Latest successful checks', icon: Activity, tone: 'amber' },
  ]
  return <>
    <PageHeader title={id ? 'Repository Overview' : 'Workspace Overview'} description="Monitor repository coverage, findings and remediation activity."><Link to={'/scans' + scope} className="button primary"><Plus size={17} /> New scan</Link></PageHeader>
    <div className="view-picker"><label>Scope<select value={id || ''} onChange={(event) => setParams(event.target.value ? { repository: event.target.value } : {})}><option value="">All my repositories</option>{repositories.data?.map((repo) => <option key={repo._id} value={repo._id}>{repo.name}</option>)}</select></label></div>
    <ErrorMessage error={summary.error || scans.error || repositories.error} />
    <div className="stat-grid">{rows.map(({ label, value, detail, icon: Icon, tone }) => <div className="panel stat" key={label}><span className={`stat-icon ${tone}`}><Icon size={19} /></span><p>{label}</p><strong>{value ?? '—'}</strong><small>{detail}</small></div>)}</div>
    <div className="overview-grid">
      <Panel title="Vulnerability trend" description="High and critical findings across the latest 100 completed scans" action={trend.length > 0 && <div className="legend"><span>High</span><span>Critical</span></div>}>
        {summary.isPending ? <Loading /> : trend.length ? <Suspense fallback={<Loading />}><TrendChart trend={trend} repositories={repositories.data} /></Suspense> : <Empty title="No scan history">Run a scan to see vulnerability activity.</Empty>}
      </Panel>
      <Panel title="Remediation progress" description={id ? 'Selected repository' : 'All your repositories'}>
        <div className="remediation-summary"><div className="remediation-icon"><ShieldCheck size={25} /></div><div><strong>{metrics?.verified ?? '—'}</strong><p>Verified remediations</p></div></div>
        <div className="remediation-summary active-summary"><div className="remediation-icon"><ShieldAlert size={24} /></div><div><strong>{metrics?.active ?? '—'}</strong><p>Open critical and high findings excluding Git history</p></div></div>
        {!!metrics?.historical && <p className="panel-inset"><Link to={'/secrets?exposure=historical' + (id ? '&repository=' + encodeURIComponent(id) : '')}>{metrics.historical} historical credential findings</Link></p>}
        <p className="panel-inset">Fixed / {metrics?.fixed ?? '-'} / Pending verification / {metrics?.pending ?? '-'}</p>
        <Link to={'/remediation' + scope} className="panel-link">View remediation <ArrowRight size={15} /></Link>
      </Panel>
    </div>
    <Panel title="Recent scans" description="Latest repository scan activity" action={<Link to={'/scans' + scope} className="button secondary">View scans <ArrowRight size={15} /></Link>}>
      {scans.isPending ? <Loading /> : activity.length ? <DataTable columns={['Repository', 'Scanners', 'Status', 'Date']}>
        {activity.map((scan) => <tr key={scan.id || scan.name}><td><div className="table-title"><span className="repo-icon"><GitFork size={16} /></span><div>{scan.id ? <Link to={`/scans/${scan.id}`}>{scan.name}</Link> : <strong>{scan.name}</strong>}<small>{scan.source}</small></div></div></td><td>{scan.tools} selected</td><td><Badge>{scan.status}</Badge></td><td>{scan.date}</td></tr>)}
      </DataTable> : <Empty title="No scans yet"><Link to={'/scans' + scope}>Open Scan center</Link></Empty>}
    </Panel>
  </>
}
