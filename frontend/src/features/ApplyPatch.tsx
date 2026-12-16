import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, labels, scanActive, type ScanDetails, type Finding, type Review, type Scan } from '../api'
import { Button, ErrorMessage } from '../ui'

type Picker = Window & { showOpenFilePicker?: () => Promise<FileSystemFileHandle[]> }

export function replaceOnce(source: string, before: string, after: string) {
  const newline = source.includes('\r\n') ? '\r\n' : '\n'
  const adapt = (text: string) => text.replace(/\r?\n/g, newline)
  const original = adapt(before)
  const offset = source.indexOf(original)
  if (!original.trim() || offset < 0 || source.lastIndexOf(original) !== offset) {
    throw new Error('The original text must match exactly once. Review the file and approve a more specific patch.')
  }
  return source.slice(0, offset) + adapt(after) + source.slice(offset + original.length)
}

export function ApplyPatch({ review, finding, repository, scanId }: { review: Review; finding: Finding; repository: string; scanId: string }) {
  const client = useQueryClient()
  const [written, setWritten] = useState(false)
  const [external, setExternal] = useState(false)
  const manualOnly = !review.original?.trim() || review.currentState === 'fixed'
  const endpoint = '/scans/' + (review.sourceScan || scanId) + '/findings/' + finding.fingerprint + '/review'
  const record = (action: string) => api<Review>(endpoint, 'PUT', { action, version: review.updatedAt })
  const apply = useMutation({
    mutationFn: async () => {
      if (!written && !external) {
        const picker = (window as Picker).showOpenFilePicker
        if (!picker) throw new Error('Use Chrome or Edge on localhost or HTTPS, or apply the saved diff manually.')
        const [handle] = await picker.call(window)
        const file = await handle.getFile()
        if (finding.path && file.name !== finding.path.split('/').pop()) throw new Error('Select the reported file.')
        if (file.size > 5000000) throw new Error('Choose a UTF-8 text file under 5 MB.')
        const source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer())
        if (source.includes('\0')) throw new Error('Binary files are unsupported.')
        const next = replaceOnce(source, review.original || '', review.proposed || '')
        if (!window.confirm('Write the approved change to ' + file.name + '? Confirm the repository and file path before continuing.')) return
        const approval = await record('prepare')
        if (approval.original !== review.original || approval.proposed !== review.proposed) throw new Error('The saved patch changed. Refresh and review again.')
        const stream = await handle.createWritable()
        try {
          const current = await handle.getFile()
          if (current.lastModified !== file.lastModified || current.size !== file.size) throw new Error('File changed during approval.')
          await stream.write(next)
          await stream.close()
        } catch (error) {
          await stream.abort().catch(() => {})
          throw error
        }
        setWritten(true)
      }
      await record('applied')
      await client.invalidateQueries({ predicate: q => ['current','scan','overview','secrets'].includes(String(q.queryKey[0])) })
    },
  })
  const rescan = useMutation({
    mutationFn: () => api<Scan>('/scans', 'POST', { repository, tools: [finding.scanner] }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['scans'] }),
  })
  const id = rescan.data?._id
  const result = useQuery({
    queryKey: ['verification', id], enabled: !!id, retry: false,
    queryFn: async () => {
      let data = await api<ScanDetails>('/scans/' + id)
      // The worker publishes scan completion just before saving review evidence.
      if (data.findings.some(f => f.fingerprint === finding.fingerprint && f.state === 'fixed') &&
          !data.reviews.some(r => r.fingerprint === finding.fingerprint && r.verifiedScan)) {
        await new Promise(resolve => setTimeout(resolve, 800))
        data = await api<ScanDetails>('/scans/' + id)
      }
      if (!scanActive(data)) {
        await client.invalidateQueries({ predicate: q => ['scan','current','overview','scans','secrets'].includes(String(q.queryKey[0])) })
      }
      return data
    },
    refetchInterval: q => q.state.data && scanActive(q.state.data) ? 1800 : false,
  })
  const busy = rescan.isPending || (!!id && (result.isPending || (!!result.data && scanActive(result.data))))
  const scanner = labels[finding.scanner] || finding.scanner
  const insufficient = result.data && !scanActive(result.data) && !result.data.findings.some(f => f.fingerprint === finding.fingerprint)
  if (review.appliedAt || finding.scanner === 'gitleaks' || review.status === 'AWAITING RESCAN') return <section className="assistant">
    {review.status === 'FAILED VERIFICATION' ? <p role="status"><b>Still unresolved.</b> {scanner} reported this finding after application. Check the registered source and revise the fix. <Link to={'/scans/' + review.evidenceScan}>View evidence</Link></p>
      : finding.scanner === 'gitleaks' ? <p>Approval does not rotate credentials. Rotate or revoke the credential, remove it from source and rescan. A scan cannot confirm revocation.</p>
      : <p role="status">Awaiting a successful {scanner} rescan.</p>}
    <p>Check that the registered source contains the change. For GitHub, push the commit to the scanned branch first.</p>
    <Button type="button" disabled={busy} onClick={() => rescan.mutate()}>{busy ? 'Rescanning…' : 'Rescan with ' + scanner}</Button>
    {id && <Link to={'/scans/' + id + '?finding=' + finding.fingerprint}>View verification scan</Link>}
    {insufficient && <p role="alert">Scan inconclusive. No usable result for this finding. Check scanner coverage and retry.</p>}
    <ErrorMessage error={rescan.error || result.error}/>
  </section>
  return <section className="assistant">
    <p>Approval saved. No source code was changed by approval.</p>
    {written ? <p>File written. Save the application record before rescanning.</p> : <>
      {!manualOnly && <p>Review the diff above. Choose the file in your checkout and confirm the write.</p>}
      <label className="confirm"><input type="checkbox" disabled={apply.isPending} checked={external} onChange={e => setExternal(e.target.checked)}/> I already applied this exact patch manually</label>
    </>}
    <Button type="button" disabled={apply.isPending || (manualOnly && !external && !written)} onClick={() => apply.mutate()}>
      {apply.isPending ? 'Saving…' : written || external ? 'Record application' : manualOnly ? 'Confirm manual application' : 'Apply patch'}
    </Button>
    <ErrorMessage error={apply.error}/>
  </section>
}
