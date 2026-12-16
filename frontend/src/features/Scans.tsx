import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play } from 'lucide-react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, labels, scanActive, type Repository, type Scan } from '../api'
import { Badge, Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

interface Inspection {
  languages: string[]; frameworks: string[]; manifests: string[]; infrastructure: string[]
  git: boolean; branch?: string; revision?: string; archive: boolean; archiveError?: string; archiveHelp: string
  plan: { tool: string; level: string; reason: string }[]
}

export default function Scans() {
  const [params] = useSearchParams()
  const [tools, setTools] = useState<string[] | null>(null)
  const [chosen, setChosen] = useState(() => params.get('repository') || '')
  const client = useQueryClient()
  const navigate = useNavigate()
  const repositories = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories') })
  const available = repositories.data?.filter((repository) => !repository.deletingAt) || []
  const selected = available.find((repository) => repository._id === chosen) || available[0]
  const inspection = useQuery({
    queryKey: ['inspection', selected?._id], enabled: !!selected,
    queryFn: () => api<Inspection>(`/repositories/${selected._id}/inspection`),
    refetchOnWindowFocus: true,
  })
  const info = inspection.data
  const displayed = info?.plan.filter(item => info.archive || !['image','scout'].includes(item.tool)) || []
  const applicable = displayed.filter((item) => ['Required', 'Recommended', 'Optional'].includes(item.level)) || []
  const selectedTools = applicable.filter(({ tool, level }) => tools ? tools.includes(tool) : level !== 'Optional').map((item) => item.tool)
  const history = selected ? `?repository=${selected._id}` : ''
  const scans = useQuery({ queryKey: ['scans', history], enabled: !!selected, queryFn: () => api<Scan[]>('/scans' + history), refetchInterval: (query) => query.state.data?.some(scanActive) ? 2000 : false })
  const start = useMutation({ mutationFn: (repository: string) => api<Scan>('/scans', 'POST', { repository, tools: selectedTools }), onSuccess: async (scan) => { await client.invalidateQueries({ queryKey: ['scans'] }); await client.invalidateQueries({ queryKey: ['overview'] }); navigate(`/scans/${scan._id}`) } })
  return <>
    <PageHeader title="Scan center" description="Queue security scans and review scanner coverage." />
    <ErrorMessage error={repositories.error || scans.error} />
    <Panel title="New scan" description="Choose a repository and the scanners to run.">
      {repositories.isPending ? <Loading /> : selected ? <form className="scan-form" onSubmit={(event) => { event.preventDefault(); start.mutate(selected._id) }}>
        <label>Repository<select name="repository" value={selected._id} onChange={(event) => {
          setChosen(event.target.value)
          setTools(null)
        }}>{available.map((repo) => <option value={repo._id} key={repo._id}>{repo.name}</option>)}</select></label>
        <fieldset><legend>Recommended Scans</legend>
          <Button type="button" variant="secondary" disabled={inspection.isFetching} onClick={() => { setTools(null); void inspection.refetch() }}>Inspect again</Button>
          {inspection.isFetching && <Loading />}
          <ErrorMessage error={inspection.error} />
          {info && <>
            {info.revision && <p>Branch <strong>{info.branch || 'Detached HEAD'}</strong> · Latest commit <code title={info.revision}>{info.revision.slice(0, 12)}</code></p>}
            {info.git && <p>{selected.kind === 'github' ? 'Each scan fetches the latest pushed commit on this branch.' : 'Each scan reads committed files on this branch. Commit local edits before scanning.'}</p>}
            <p>{[...info.languages, ...info.frameworks, ...info.manifests, ...info.infrastructure, info.git && 'Git', info.archive && 'image.tar'].filter(Boolean).join(' / ') || 'No recognized technologies'}</p>
            <DataTable columns={['Scanner', 'Applicability', 'Reason']}>{displayed.map(({ tool, level, reason }) => <tr key={tool}>
              <td><label className="confirm"><input type="checkbox" disabled={!applicable.some((item) => item.tool === tool)} checked={selectedTools.includes(tool)} onChange={(event) => setTools(event.target.checked ? [...selectedTools, tool] : selectedTools.filter((value) => tool !== value))} />{labels[tool]}</label></td>
              <td><Badge>{level}</Badge></td><td>{reason}</td></tr>)}</DataTable>
            <p>Selected checks / {selectedTools.map((tool) => labels[tool]).join(', ') || 'None'}</p>
            {applicable.some((item) => item.level === 'Required' && !selectedTools.includes(item.tool)) && <p>Unselected required checks will leave coverage incomplete.</p>}
            {info.archiveError && <p role="alert">{info.archiveError}</p>}
            {!info.archive && <details><summary>Enable optional container checks (Trivy and Docker Scout)</summary><p>{info.archiveHelp} Inspect again after adding the file.</p></details>}
          </>}
        </fieldset>
        {selectedTools.includes('sonarqube') && <p>SonarQube submits the source snapshot to the configured server and waits for analysis to finish.</p>}
        <Button type="submit" disabled={!selectedTools.length || start.isPending || inspection.isFetching || inspection.isError}><Play size={15} /> {start.isPending ? 'Queuing…' : 'Scan now'}</Button><ErrorMessage error={start.error} />
      </form> : <Empty title="A repository is required"><Link to="/repositories">Connect a repository</Link></Empty>}
    </Panel>
    <Panel title="Scan history" description="Latest 100 scans for the selected repository">
      {!selected && !repositories.isPending ? <Empty title="Select a repository to view scans" /> : repositories.isPending || scans.isPending ? <Loading /> : scans.data?.length ? <DataTable columns={['Repository', 'Branch / commit', 'Queued', 'Status', 'High / Critical', 'Historical secrets', 'Progress', 'Details']}>
        {scans.data.map((scan) => <tr key={scan._id}><td>{repositories.data?.find((repo) => repo._id === scan.repository)?.name || 'Repository'}</td><td>{scan.revision ? <><code title={scan.revision}>{scan.revision.slice(0, 12)}</code><small>{scan.inventory?.branch || 'Detached'} · {scan.inventory?.changes?.relation || 'No comparison'}</small></> : scan.inventory ? 'Local folder' : 'Unavailable'}</td><td>{new Date(scan.createdAt).toLocaleString()}<small>{scan._id.slice(-8)}</small></td><td><Badge>{scan.status}</Badge></td><td>{scan.counts ? `${scan.counts.high} / ${scan.counts.critical}` : 'Unavailable'}</td><td>{scan.counts ? scan.counts.historical || 0 : '—'}</td><td>{scan.progress}%</td><td><Link to={`/scans/${scan._id}`}>Open scan</Link></td></tr>)}
      </DataTable> : <Empty title="No scan history" />}
    </Panel>
  </>
}
