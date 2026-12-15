import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GitFork, Plus } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type Repository } from '../api'
import { Badge, Button, DataTable, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

function DeleteDialog({ repo, close, onDeleted }: { repo: Repository; close: () => void; onDeleted: (name: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [confirmation, setConfirmation] = useState('')
  const remove = useMutation({
    mutationFn: () => api<{ name: string }>(`/repositories/${repo._id}`, 'DELETE', { confirmation }),
    onSuccess: (result) => onDeleted(result.name),
  })
  useEffect(() => { dialog.current?.showModal() }, [])
  return <dialog ref={dialog} className="delete-dialog" aria-labelledby="delete-title" onClose={close} onCancel={(event) => { if (remove.isPending) event.preventDefault() }}>
    <form onSubmit={(event) => { event.preventDefault(); if (confirmation === repo.name) remove.mutate() }}>
      <h2 id="delete-title">Delete {repo.name}?</h2>
      <p>ShieldOps will remove this repository, its scans, findings, reviews and reports. Your source files and Git history stay intact.</p>
      <p>Enter <strong>{repo.name}</strong> to confirm.</p>
      <label>Repository name<input value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="off" required /></label>
      <ErrorMessage error={remove.error} />
      <div className="page-actions">
        <Button variant="secondary" type="button" disabled={remove.isPending} onClick={close}>Cancel</Button>
        <Button type="submit" className="danger-button" disabled={confirmation !== repo.name || remove.isPending}>{remove.isPending ? 'Deleting…' : 'Delete repository'}</Button>
      </div>
    </form>
  </dialog>
}

export default function Repositories({ policies = false }: { policies?: boolean }) {
  const [show, setShow] = useState(false)
  const [kind, setKind] = useState('github')
  const [deleting, setDeleting] = useState<Repository | null>(null)
  const [notice, setNotice] = useState('')
  const client = useQueryClient()
  const navigate = useNavigate()
  const account = useQuery({ queryKey: ['local-account'], queryFn: () => api<{ account?: string }>('/session'), enabled: show && kind === 'local' })
  const query = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories') })
  const add = useMutation({ mutationFn: (data: Record<string, FormDataEntryValue>) => api<Repository>('/repositories', 'POST', data), onSuccess: async (repository) => { setShow(false); await client.invalidateQueries({ queryKey: ['repositories'] }); await client.invalidateQueries({ queryKey: ['overview'] }); navigate(`/scans?repository=${repository._id}`) } })
  const policy = useMutation({ mutationFn: ({ id, threshold }: { id: string; threshold: string }) => api(`/repositories/${id}/policy`, 'PATCH', { threshold }), onSuccess: async () => { await client.invalidateQueries({ queryKey: ['repositories'] }); await client.invalidateQueries({ queryKey: ['scan'] }) } })
  return <>
    <PageHeader title={policies ? 'Security policies' : 'Repositories'} description={policies ? 'Set the severity that fails each repository’s scan gate.' : 'Manage GitHub repositories and local source folders.'}>{!policies && <Button onClick={() => setShow(!show)}>{show ? 'Close form' : <><Plus size={17} /> Add repository</>}</Button>}</PageHeader>
    {show && !policies && <Panel title="Add a repository"><form className="inline-form" onSubmit={(event) => { event.preventDefault(); add.mutate(Object.fromEntries(new FormData(event.currentTarget))) }}>
      <label>Name<input name="name" required maxLength={100} placeholder="Platform API" /></label><label>Source type<select name="kind" value={kind} onChange={(event) => setKind(event.target.value)}><option value="github">GitHub repository</option><option value="local">Local folder</option></select></label><label>{kind === 'github' ? 'GitHub repository' : 'Folder name'}<input name="source" required maxLength={220} placeholder={kind === 'github' ? 'owner/repository' : 'platform-api'} /></label><label>Branch<input name="branch" maxLength={100} placeholder={kind === 'github' ? 'Default branch' : 'Optional for Git folders'} /></label><Button type="submit" disabled={add.isPending}>{add.isPending ? 'Adding…' : 'Add repository'}</Button>
    </form>{kind === 'local' && account.data && <p>Place the folder under <code>repositories/{account.data.account ? `.accounts/${account.data.account}/` : ''}</code> on the worker host.</p>}<ErrorMessage error={add.error || account.error} /></Panel>}
    <ErrorMessage error={query.error || policy.error} />
    {notice && <p role="status" className="success-note">{notice}</p>}
    <Panel title={policies ? 'Repository thresholds' : 'Connected sources'} description={policies ? 'Risk acceptance is managed from an individual finding.' : undefined}>
      {query.isPending ? <Loading /> : query.data?.length ? <DataTable columns={policies ? ['Repository', 'Fail at or above'] : ['Repository', 'Source type', 'Policy threshold', 'Actions']}>
        {query.data.map((repo) => <tr key={repo._id}><td><div className="table-title"><span className="repo-icon"><GitFork size={16} /></span><div><Link to={`/?repository=${repo._id}`}>{repo.name}</Link><small>{repo.source}{repo.branch && ' · ' + repo.branch}</small></div></div></td>{policies ? <td><select aria-label={`Threshold for ${repo.name}`} value={repo.threshold} disabled={policy.isPending || Boolean(repo.deletingAt)} onChange={(event) => policy.mutate({ id: repo._id, threshold: event.target.value })}>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((severity) => <option key={severity}>{severity}</option>)}</select></td> : <><td>{repo.kind === 'github' ? 'GitHub' : 'Local folder'}</td><td><Badge>{repo.threshold}</Badge></td><td><div className="repository-actions">
          {repo.deletingAt ? <Badge>Deletion pending</Badge> : <Link to={`/scans?repository=${repo._id}`}>Scan repository</Link>}
          {repo.canDelete && <button className="text-button danger-text" type="button" aria-label={`Delete ${repo.name}`} onClick={() => { setNotice(''); setDeleting(repo) }}>{repo.deletingAt ? 'Retry deletion' : 'Delete repository'}</button>}
        </div></td></>}</tr>)}
      </DataTable> : <Empty title="No repositories connected">{policies ? <Link to="/repositories">Connect a repository</Link> : 'Add a source to run your first scan.'}</Empty>}
    </Panel>
    {deleting && <DeleteDialog repo={deleting} close={() => setDeleting(null)} onDeleted={(name) => {
      setDeleting(null)
      setNotice(`${name} was deleted.`)
      for (const key of ['repositories', 'scans', 'scan', 'overview', 'reports', 'sbom', 'secrets']) void client.invalidateQueries({ queryKey: [key] })
    }} />}
  </>
}
