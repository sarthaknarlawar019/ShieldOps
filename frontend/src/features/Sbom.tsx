import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api, scanActive, shortDate, type Sbom, type Scan, type ScanDetails } from '../api'
import { Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

function Export({ sbom }: { sbom: Sbom }) {
  return <Button variant="secondary" onClick={() => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(sbom, null, 2)], { type: 'application/json' }))
    const anchor = document.createElement('a')
    anchor.href = url; anchor.download = 'shieldops.cdx.json'; anchor.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }}><Download size={15} /> CycloneDX JSON</Button>
}

export default function SbomPage() {
  const [selected, setSelected] = useState('')
  const [page, setPage] = useState(0)
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans'), refetchInterval: query => query.state.data?.some(scanActive) ? 2500 : false })
  const available = (scans.data || []).filter((scan) => scan.results.some((result) => result.tool === 'sbom' && ['PASSED', 'completed'].includes(result.status)) && ['completed', 'partial'].includes(scan.status))
  const id = selected || available[0]?._id
  const sbom = useQuery({ queryKey: ['sbom', id], queryFn: () => api<Sbom>(`/scans/${id}/sbom`), enabled: Boolean(id) })
  const details = useQuery({ queryKey: ['scan', id], queryFn: () => api<ScanDetails>(`/scans/${id}`), enabled: Boolean(id) })
  const vulnerable = new Set(details.data?.findings.filter((finding) => finding.category === 'dependency' && finding.state !== 'fixed').map((finding) => finding.subject))
  const dependencies = new Map(sbom.data?.dependencies?.map((entry) => [entry.ref, entry.dependsOn || []]))
  const components = sbom.data?.components || []
  const pages = Math.ceil(components.length / 40)
  return <>
    <PageHeader title="SBOM explorer" description="Explore components, direct dependency links, licenses and matched findings." />
    <ErrorMessage error={scans.error || sbom.error || details.error} />
    {scans.isPending ? <Loading /> : available.length ? <div className="view-picker"><label>Scan<select value={id} onChange={(event) => { setSelected(event.target.value); setPage(0) }}>{available.map((scan) => <option key={scan._id} value={scan._id}>{shortDate(scan.createdAt)} · {scan._id.slice(-8)}{scan.revision && ' · ' + scan.revision.slice(0, 12)}</option>)}</select></label></div> : <Empty title="No SBOMs available"><Link to="/scans">Run a scan with CycloneDX SBOM enabled</Link></Empty>}
    {id && sbom.isPending && <Loading />}
    {sbom.data && <Panel title="Components" description={`${components.length} components in the CycloneDX document`} action={<Export sbom={sbom.data} />}>
      {components.length ? <><DataTable columns={['Package', 'Version', 'License', 'Dependencies', 'Matched findings']}>
        {components.slice(page * 40, (page + 1) * 40).map((item, index) => { const linked = dependencies.get(item['bom-ref'] || '') || []; return <tr key={item['bom-ref'] || `${item.name}-${index}`}><td><strong>{item.name}</strong><small>{item.type}</small></td><td>{item.version || '—'}</td><td>{item.licenses?.map((entry) => entry.expression || entry.license?.id || entry.license?.name).filter(Boolean).join(', ') || 'Unavailable'}</td><td>{linked.length ? <details><summary>{linked.length} direct</summary><ul>{linked.map((link) => <li key={link}>{components.find((component) => component['bom-ref'] === link)?.name || link}</li>)}</ul></details> : '—'}</td><td>{vulnerable.has(`${item.name}@${item.version}`) ? <Link to={`/scans/${id}`}>View findings</Link> : '—'}</td></tr> })}
      </DataTable>{pages > 1 && <div className="pagination"><Button variant="secondary" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button><span>Page {page + 1} of {pages}</span><Button variant="secondary" disabled={page + 1 === pages} onClick={() => setPage(page + 1)}>Next</Button></div>}</> : <Empty title="No package components in this SBOM" />}
    </Panel>}
  </>
}
