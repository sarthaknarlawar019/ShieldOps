import { useMutation } from '@tanstack/react-query'
import { Sparkles } from 'lucide-react'
import { api } from '../api'
import { Button, ErrorMessage } from '../ui'

interface Advice {
  cause: string; impact: string; conditions: string; priority: string; changes: string; replacement: string | null
}

export function Assistant({ path, enabled, code, onDraft }: {
  path: string; enabled?: boolean; code: string; onDraft: (changes: string, replacement: string) => void
}) {
  const request = useMutation({ mutationFn: (source: string) => api<Advice>(path, 'POST', { code: source }) })
  const answer = request.variables === code ? request.data : undefined
  return <section className="assistant">
    <strong><Sparkles size={16} /> AI review</strong>
    {enabled ? <>
      <p>Send scanner details and project context to the configured model. For a patch, include the original code below. Remove secrets before sending.</p>
      <Button type="button" variant="secondary" disabled={request.isPending} onClick={() => request.mutate(code)}>
        {request.isPending ? 'Analyzing…' : code.trim() ? 'Explain & suggest patch' : 'Explain finding'}
      </Button>
      <ErrorMessage error={request.error} />
      {answer && <>
        <p><b>Cause</b> {answer.cause}</p><p><b>Impact</b> {answer.impact}</p>
        <p><b>Exposure conditions</b> {answer.conditions}</p><p><b>Priority</b> {answer.priority}</p>
        <p><b>Suggested changes</b> {answer.changes}</p>
        {answer.replacement && <>
          <div className="diff-fields w-full"><div><b>Original</b><pre>{code}</pre></div><div><b>Proposed</b><pre>{answer.replacement}</pre></div></div>
          <Button type="button" onClick={() => onDraft(answer.changes, answer.replacement!)}>Replace plan and proposed code with draft</Button>
        </>}
        <small>Verify AI suggestions before approving. Applying an approved patch requires a separate action.</small>
      </>}
    </> : <p>AI is off. Configure AI_ENDPOINT and AI_MODEL on the API server to enable explanations and patch drafts.</p>}
  </section>
}
