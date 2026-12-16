import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api, labels, scanActive, shortDate, type Report, type Scan } from '../api'
import { Badge, Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

export default function Reports() {
  const client = useQueryClient()
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans'), refetchInterval: query => query.state.data?.some(scanActive) ? 2500 : false })
  const reports = useQuery({ queryKey: ['reports'], queryFn: () => api<Report[]>('/reports'), refetchInterval: (query) => query.state.data?.some(scanActive) ? 2000 : false })
  const generate = useMutation({ mutationFn: (data: Record<string, FormDataEntryValue>) => api('/reports', 'POST', data), onSuccess: () => client.invalidateQueries({ queryKey: ['reports'] }) })
  const available = scans.data?.filter((scan) => ['completed', 'partial', 'failed'].includes(scan.status))
  return <>
    <PageHeader title="Security reports" description="Generate PDF reports from stored scan results."><Link className="button secondary" to="/assistant?mode=report">AI security report</Link></PageHeader>
    <ErrorMessage error={scans.error || reports.error} />
    <Panel title="Generate report">{scans.isPending ? <Loading /> : available?.length ? <form className="inline-form" onSubmit={(event) => { event.preventDefault(); generate.mutate(Object.fromEntries(new FormData(event.currentTarget))) }}>
      <label>Scan<select name="scan">{available.map((scan) => <option value={scan._id} key={scan._id}>{shortDate(scan.createdAt)} · {scan._id.slice(-8)}{scan.revision && ' · ' + scan.revision.slice(0, 12)}</option>)}</select></label>
      <label>Report format<select name="format"><option value="executive">Executive security report</option><option value="technical">Technical vulnerability report</option><option value="compliance">Compliance assessment</option></select></label><Button type="submit" disabled={generate.isPending}>Generate PDF</Button>
    </form> : <Empty title="A finished scan is required"><Link to="/scans">Open Scan center</Link></Empty>}<ErrorMessage error={generate.error} /></Panel>
    <Panel title="Report history">{reports.isPending ? <Loading /> : reports.data?.length ? <DataTable columns={['Format', 'Scan', 'Created', 'Status', 'Download']}>
      {reports.data.map((report) => <tr key={report._id}><td>{labels[report.format]}</td><td><Link to={`/scans/${report.scan}`}>{report.scan.slice(-8)}</Link></td><td>{shortDate(report.createdAt)}</td><td><Badge>{report.status}</Badge>{report.error && <small>{report.error}</small>}</td><td>{report.status === 'completed' ? <a className="download" href={`/api/reports/${report._id}/pdf`}><Download size={15} /> PDF</a> : '—'}</td></tr>)}
    </DataTable> : <Empty title="No reports generated" />}</Panel>
  </>
}
