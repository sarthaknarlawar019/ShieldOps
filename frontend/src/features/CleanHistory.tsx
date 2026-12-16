import { useEffect, useId, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createPortal } from 'react-dom'
import { Link } from 'react-router-dom'
import { X } from 'lucide-react'
import { api, type Finding } from '../api'
import { Button, ErrorMessage, Loading } from '../ui'
import { DeploymentSummary } from './ScanOutcome'

type Operation = 'backup' | 'preview' | 'clean' | 'publish' | 'rescan'
interface Plan {
  needsPublishSetup?: string
  id: string
  state: 'ready' | 'backed-up' | 'previewed' | 'cleaned' | 'published' | 'verifying' | 'verified' | 'unverified'
  action?: Operation
  repository: string
  source: string
  branch: string
  revision: string
  backup?: string
  changes?: number
  commits?: string[]
  files?: string[]
  rewritten?: string
  publishedAt?: string
  verification?: string
  progress?: number
  error?: string
}
const progress = {
  backup: 'Creating and verifying the backup…',
  preview: 'Checking affected files and commits…',
  clean: 'Rewriting the isolated copy and checking its file tree…',
  publish: 'Checking the remote branch, publishing and queuing verification…',
  rescan: 'Queuing a full-history Gitleaks rescan…',
}

export function CleanHistory({ finding, scan, inline, verifiedScan }: { finding: Finding; scan: string; inline?: boolean; verifiedScan?: string }) {
  const title = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  const [open, setOpen] = useState(false)
  const [rotated, setRotated] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const [publishing, setPublishing] = useState(false)
  const client = useQueryClient()
  const path = '/scans/' + scan + '/findings/' + finding.fingerprint + '/cleanup'
  const query = useQuery({
    queryKey: ['cleanup', path], enabled: open,
    queryFn: () => api<Plan>(path),
    refetchInterval: q => q.state.data?.action || q.state.data?.state === 'verifying' ? 1500 : false,
  })
  const plan = query.data
  const submit = useMutation({
    mutationFn: (action: Operation) => api<Plan>(path, 'POST', {
      action,
      ...(action === 'backup' && { rotated }),
      ...(action === 'clean' && { rotated, approved: true, backup: plan?.backup }),
      ...(action === 'publish' && { confirmation, rewritten: plan?.rewritten }),
    }),
    onSuccess: result => {
      client.setQueryData(['cleanup', path], result)
      setConfirmation('')
      setPublishing(false)
    },
  })
  useEffect(() => {
    if (open && (plan?.state === 'verified' || plan?.state === 'unverified')) {
      void client.invalidateQueries({ predicate: q => ['scan','current','overview','scans','secrets'].includes(String(q.queryKey[0])) })
    }
  }, [client, open, plan?.state])
  const action = submit.isPending ? submit.variables : plan?.action
  const phrase = 'PUBLISH ' + plan?.source + '/' + plan?.branch
  if (!open && verifiedScan) return <Link to={'/scans/' + verifiedScan}>View verified fix</Link>
  return <>
    <Button type="button" variant="secondary" onClick={() => { setOpen(true); dialog.current?.showModal() }}>{inline ? 'Resolve history' : 'Clean Git History'}</Button>
    {createPortal(<dialog className="delete-dialog cleanup-dialog" ref={dialog} aria-labelledby={title}
      onClose={() => { setOpen(false); setPublishing(false); setRotated(false); setConfirmation(''); submit.reset() }}>
      <header className="repository-actions justify-between">
        <h2 id={title}>Clean Git History</h2>
        <button aria-label="Close cleanup" onClick={() => dialog.current?.close()}><X size={18}/></button>
      </header>
      {query.isPending && <Loading/>}
      <ErrorMessage error={query.error || submit.error}/>
      {plan && <div className="cleanup-body">
        <div><strong>{plan.repository} · {plan.branch}</strong><p>{plan.source} · Scanned tip {plan.revision.slice(0,12)}</p></div>
        {plan.state === 'cleaned' && <div className="cleanup-body">
          <strong>Local cleanup saved · Publication pending</strong>
          <p>Approval and local cleanup leave the scanned branch unchanged. Publish the saved rewrite to start verification.</p>
          {plan.needsPublishSetup && <p>GitHub publication is disabled. In .env set <code>SHIELDOPS_GITHUB_PUBLISH_ID={plan.needsPublishSetup}</code> and a repository write token in <code>SHIELDOPS_GITHUB_PUBLISH_TOKEN</code>. Recreate the API and worker, then reopen this dialog.</p>}
        </div>}
        <p>Git history will be rewritten for <b>{finding.path}</b>. All older versions of this file will be removed from this branch. Current files are preserved. Commit IDs change and signatures may be lost. Coordinate with collaborators.</p>
        <p>Other branches, tags, clones and backups may retain the old credential.</p>
        {plan.backup && <div><strong>Backup verified</strong><p>Worker backup · /home/node/cleanup/{plan.id}/original.bundle</p><p>SHA-256</p><code>{plan.backup}</code></div>}
        {plan.commits && <div>
          <strong>Cleanup preview</strong>
          <p>{plan.files?.join(', ')} · {plan.changes} commits touching this path. Later descendants may also change IDs.</p>
          <details open><summary>Affected commits (up to 100)</summary>
            <div className="commit-list">{plan.commits.map(commit => <code key={commit}>{commit}</code>)}</div>
          </details>
        </div>}
        {plan.rewritten && <p>Local rewrite complete · {plan.rewritten.slice(0,12)} · Current tree verified</p>}
        {plan.publishedAt && <p>Publication confirmed on {plan.branch} at {new Date(plan.publishedAt).toLocaleString()}.</p>}
        {plan.error && !plan.needsPublishSetup && <div className="error" role="alert">{plan.error}</div>}
        {action ? <p role="status">{progress[action]}</p> : <>
          {['ready','backed-up','previewed'].includes(plan.state) && <label className="confirm"><input type="checkbox" checked={rotated} onChange={e => setRotated(e.target.checked)}/> I have rotated or revoked this credential.</label>}
          {plan.state === 'ready' && <Button disabled={!rotated} onClick={() => submit.mutate('backup')}>Create Backup</Button>}
          {plan.state === 'backed-up' && <Button onClick={() => submit.mutate('preview')}>Preview Cleanup</Button>}
          {plan.state === 'previewed' && <Button disabled={!rotated} onClick={() => submit.mutate('clean')}>Approve and Clean History</Button>}
          {plan.state === 'cleaned' && !plan.needsPublishSetup && (publishing ? <>
            <p>This force-push replaces the registered branch if its tip is unchanged. A full-history Gitleaks scan follows publication.</p>
            <label>Type {phrase}<input autoComplete="off" value={confirmation} onChange={e => setConfirmation(e.target.value)}/></label>
            <Button disabled={confirmation !== phrase} onClick={() => submit.mutate('publish')}>Confirm force-push</Button>
            <button onClick={() => { setPublishing(false); setConfirmation('') }}>Cancel publication</button>
          </> : <Button variant="secondary" onClick={() => setPublishing(true)}>Publish Rewritten History</Button>)}
          {plan.state === 'verifying' && <p role="status">Running full-history Gitleaks and required checks · {plan.progress ?? 0}%</p>}
          {plan.state === 'verified' && plan.verification && <DeploymentSummary id={plan.verification}/>}
          {plan.state === 'verified' && <p className="success-note" role="status">VERIFIED FIXED · Gitleaks confirmed removal on the published branch.</p>}
          {['published','unverified'].includes(plan.state) && <Button onClick={() => submit.mutate('rescan')}>Retry verification</Button>}
        </>}
        {plan.verification && <Link to={'/scans/' + plan.verification}>View verification scan</Link>}
      </div>}
    </dialog>, document.body)}
  </>
}
