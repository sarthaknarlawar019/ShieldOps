import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { Sparkles } from 'lucide-react'
import { api, labels, type Repository, type ScanDetails } from '../api'
import { Badge, Button, Empty, ErrorMessage, Loading, PageHeader, Panel } from '../ui'

type Mode = 'chat' | 'priorities' | 'report'
const actions = { chat: 'Ask assistant', priorities: 'Prioritize issues', report: 'Generate report' }
interface Reply {
  answer: string
  recommendations: { fingerprint: string; reason: string }[]
  latest: { date: string; status: string; checks: { tool: string; status: string }[] }
  totals: Record<string, number>
  total: number
  included: number
}
type Turn = Reply & { question: string; mode: Mode }

export default function SecurityChat() {
  const [params, setParams] = useSearchParams()
  const repos = useQuery({ queryKey: ['repositories'], queryFn: () => api<Repository[]>('/repositories') })
  const repo = repos.data?.find(r => r._id === params.get('repository')) || repos.data?.[0]
  return <>
    <PageHeader title="AI security assistant" description="Ask about current findings, plan fixes or generate a security report." />
    <ErrorMessage error={repos.error}/>
    {repos.isPending ? <Loading/> : repo ? <>
      <label className="view-picker">Repository<select value={repo._id} onChange={e => setParams({ repository: e.target.value })}>
        {repos.data?.map(r => <option key={r._id} value={r._id}>{r.name}</option>)}
      </select></label>
      <Conversation key={repo._id} repo={repo} report={params.get('mode') === 'report'}/>
    </> : <Empty title="Connect a repository first"><Link to="/repositories">Repositories</Link></Empty>}
  </>
}

function Conversation({ repo, report }: { repo: Repository; report: boolean }) {
  const [question, setQuestion] = useState('')
  const [focus, setFocus] = useState('')
  const [turns, setTurns] = useState<Turn[]>([])
  const current = useQuery({ queryKey: ['current', repo._id], queryFn: () => api<Pick<ScanDetails, 'findings' | 'aiEnabled'>>('/repositories/' + repo._id + '/findings') })
  const open = current.data?.findings.filter(f => f.state !== 'fixed') || []
  const request = useMutation({
    mutationFn: (mode: Mode) => api<Reply>('/repositories/' + repo._id + '/assistant', 'POST', {
      mode, question: mode === 'chat' ? question.trim() : '', focus: focus || undefined,
      history: mode === 'chat' ? turns.slice(-4).map(t => ({ question: t.question, answer: t.answer.slice(0, 2000) })) : [],
    }),
    onSuccess: (reply, mode) => {
      setTurns(previous => [...previous, { ...reply, mode, question: mode === 'chat' ? question.trim() : actions[mode] }])
      if (mode === 'chat') setQuestion('')
    },
  })
  if (current.isPending) return <Loading/>
  if (current.error) return <ErrorMessage error={current.error}/>
  if (!current.data.aiEnabled) return <Empty title="AI is disabled">Start the API with compose.ai.yaml and provider credentials.</Empty>
  return <>
    <Panel title={report ? 'Repository security report' : repo.name} action={<Sparkles size={18}/>}>
      <form className="finding-details" onSubmit={e => { e.preventDefault(); if (question.trim()) request.mutate('chat') }}>
        <label>Focus<select disabled={request.isPending} value={focus} onChange={e => setFocus(e.target.value)}>
          <option value="">All current issues</option>
          {open.map(f => <option key={f.fingerprint} value={f.fingerprint}>{f.severity} / {labels[f.scanner]} / {f.title.slice(0, 90)}</option>)}
        </select></label>
        <label>Question<textarea disabled={request.isPending} maxLength={1500} value={question} onChange={e => setQuestion(e.target.value)} placeholder="What remains after the latest scan?"/></label>
        <small>Requests send scanner metadata, file names and up to 50 issue summaries to the provider. Chat includes the last four turns. Keep private data out of questions. Free-tier providers may use content for training.</small>
        <div className="repository-actions">
          <Button type="submit" disabled={request.isPending || !question.trim()}>Ask assistant</Button>
          <Button type="button" variant="secondary" disabled={request.isPending} onClick={() => request.mutate('priorities')}>Prioritize issues</Button>
          <Button type="button" variant={report ? 'primary' : 'secondary'} disabled={request.isPending} onClick={() => request.mutate('report')}>Generate report</Button>
          {!!turns.length && <button type="button" className="text-button" disabled={request.isPending} onClick={() => { setTurns([]); request.reset() }}>Clear chat</button>}
        </div>
        {request.isPending && <Loading/>}<ErrorMessage error={request.error}/>
      </form>
    </Panel>
    {turns.map((turn, index) => {
      const coverage = new Date(turn.latest.date).toLocaleString() + ' / ' + turn.latest.status + ' / ' + turn.latest.checks.map(c => (labels[c.tool] || c.tool) + ' ' + c.status).join(', ')
      const summary = turn.total + ' open issues / ' + turn.included + ' supplied to AI / ' + Object.entries(turn.totals).map(([k,v]) => k + ' ' + v).join(', ')
      const items = turn.recommendations.map(r => ({ ...r, finding: open.find(f => f.fingerprint === r.fingerprint) }))
      const content = [repo.name, coverage, summary, turn.answer, ...items.map((i,n) => (n+1) + '. ' + (i.finding?.title || i.fingerprint) + ' - ' + i.reason)].join('\n\n')
      return <Panel title={turn.question} description={coverage} key={index} action={turn.mode === 'report' && <a download="shieldops-report.txt" href={'data:text/plain;charset=utf-8,' + encodeURIComponent(content)}>Download report</a>}>
        <div className="finding-details">
          <small>{summary}</small>
          <p className="whitespace-pre-wrap">{turn.answer}</p>
          {items.map((item, i) => <div key={item.fingerprint}>
            <Link to={'/findings?repository=' + repo._id + '&finding=' + item.fingerprint}>{i+1}. {item.finding?.title || 'Review finding'}</Link> {item.finding && <Badge>{item.finding.severity}</Badge>}
            <p>{item.reason}</p>
          </div>)}
          <small>AI-generated guidance. Verify against the scanner results.</small>
        </div>
      </Panel>
    }).reverse()}
  </>
}
