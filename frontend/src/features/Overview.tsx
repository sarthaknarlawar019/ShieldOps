import { useQuery } from '@tanstack/react-query'
import { DeploymentSummary } from './ScanOutcome'
import { Activity, ArrowRight, Folder, Plus, ScanLine, ShieldAlert, ShieldCheck } from 'lucide-react'
import { lazy, Suspense } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, scanActive, type Repository, type Scan } from '../api'
import { Badge, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

const TrendChart = lazy(() => import('./TrendChart'))

interface Summary { tracked?: { status: string }[]; historical?: number; prior?: number; repositories: number; scans: number; critical: number; high: number; active: number; verified: number; fixed?: number; pending?: number; trend: { id?: string; repository?: string; date: string; critical: number; high: number }[] }
export default function Overview({ email }: { email: string }) {
  const [params] = useSearchParams()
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
    { label: 'Total scans', value: metrics?.scans, detail: id ? 'Selected repository' : 'All your repositories', icon: ScanLine, tone: 'blue' },
    { label: 'Critical findings', value: metrics?.critical, detail: 'Latest successful checks', icon: ShieldAlert, tone: 'red' },
    { label: 'High findings', value: metrics?.high, detail: 'Latest successful checks', icon: Activity, tone: 'amber' },
  ]
  const total = (metrics?.verified || 0) + (metrics?.pending || 0)
  const percent = total ? Math.round(100 * (metrics?.verified || 0) / total) : 0
  return <>
    <div className="hero">
      <p className="eyebrow"><i className="dot"/> Workspace overview</p>
      <PageHeader title={id ? repositories.data?.find(repo => repo._id === id)?.name || 'Repository' : 'Good to see you, ' + email.charAt(0).toUpperCase() + email.slice(1).split(/[@._-]/)[0] + '.'} description="Here's where your security checks stand today.">
        {id && <Link to="/">All repositories</Link>}
        <Link to={'/scans' + scope} className="button secondary">New scan <Plus size={16} /></Link>
      </PageHeader>
    </div>
    <ErrorMessage error={summary.error || scans.error || repositories.error} />
    <div className="stat-grid">
      <Link to={'/remediation' + scope} className="panel velocity">
        <p className="eyebrow"><Activity size={14}/> Remediation</p>
        <div><strong>{metrics?.verified ?? '-'}</strong> / {total} <span>{percent}%</span></div>
        <small>Verified out of tracked remediations</small>
        <div className="meter"><i style={{ width: percent + '%' }}/></div>
      </Link>
      {rows.map(({ label, value, detail, icon: Icon, tone }) => <div className="panel stat" key={label}><span className={`stat-icon ${tone}`}><Icon size={19} /></span><p>{label}</p><strong>{value ?? '—'}</strong><small>{detail}</small></div>)}</div>
    {(id || repositories.data?.length === 1) && scans.data?.[0] && <div className="panel panel-inset">
      {scanActive(scans.data[0]) ? <p>Deployment status · Checks in progress</p> : <DeploymentSummary id={scans.data[0]._id}/>}
    </div>}
    <div className="overview-grid lists">
      <Panel title="Repositories" action={<Link to="/repositories" aria-label="Manage repositories"><Plus size={16}/></Link>}>
        {repositories.isPending ? <Loading/> : repositories.data?.length ? <div className="repo-list">{repositories.data.map(repo =>
          <Link key={repo._id} className="entry" aria-current={id === repo._id} to={id === repo._id ? '/' : '/?repository=' + repo._id}><Folder size={16}/><div>{repo.name}<small>{repo.source}</small></div></Link>
        )}</div> : <Empty title="No repositories"><Link to="/repositories">Add a repository</Link></Empty>}
      </Panel>
      <Panel title="Recent scans" action={<Link to={'/scans' + scope}>View all <ArrowRight size={14}/></Link>}>
        {scans.isPending ? <Loading /> : activity.length ? activity.map((scan, index) =>
          <Link className="entry" key={scan.id} to={'/scans/' + scan.id} title={scan.source + ' / ' + scan.tools + ' scanners'}>
            <small>#{index + 1}</small><div>{scan.name}<small>{scan.date}</small></div><Badge>{scan.status}</Badge>
          </Link>) : <Empty title="No scans yet"><Link to={'/scans' + scope}>Open Scan center</Link></Empty>}
      </Panel>
    </div>
    <div className="overview-grid">
      <Panel title="Vulnerability trend" description="High and critical findings across the latest 100 completed scans" action={trend.length > 0 && <div className="legend"><span>High</span><span>Critical</span></div>}>
        {summary.isPending ? <Loading /> : trend.length ? <Suspense fallback={<Loading />}><TrendChart trend={trend} repositories={repositories.data} /></Suspense> : <Empty title="No scan history">Run a scan to see vulnerability activity.</Empty>}
      </Panel>
      <Panel title="Remediation progress" description={id ? 'Selected repository' : 'All your repositories'}>
        <div className="remediation-summary"><div className="remediation-icon"><ShieldCheck size={25} /></div><div><strong>{metrics?.verified ?? '—'}</strong><p>Verified remediations</p></div></div>
        <div className="remediation-summary active-summary"><div className="remediation-icon"><ShieldAlert size={24} /></div><div><strong>{metrics?.active ?? '—'}</strong><p>Open critical and high findings excluding Git history</p></div></div>
        {!!metrics?.prior && <p className="panel-inset">{metrics.prior} prior credential records awaiting verification</p>}
        {!!metrics?.historical && <p className="panel-inset"><Link to={'/secrets?exposure=historical' + (id ? '&repository=' + encodeURIComponent(id) : '')}>{metrics.historical} historical credential findings</Link></p>}
        <div className="panel-inset">
          <p>{metrics?.verified ?? '–'} of {total} tracked items verified by a successful rescan.</p>
          {['APPROVED','APPLIED','FAILED VERIFICATION','AWAITING RESCAN'].map(status => {
            const count = metrics?.tracked?.filter(r => r.status === status).length
            return count ? <p key={status}>{count} · {status.toLowerCase()}</p> : null
          })}
          <small>{metrics?.fixed ?? '–'} fixed outside tracking</small>
        </div>
        <Link to={'/remediation' + scope} className="panel-link">View remediation <ArrowRight size={15} /></Link>
      </Panel>
    </div>
  </>
}
