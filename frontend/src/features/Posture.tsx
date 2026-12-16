import { useMutation } from '@tanstack/react-query'
import { api, type ScanDetails } from '../api'
import { Button, ErrorMessage, Panel } from '../ui'

export default function Posture({ scan }: { scan: ScanDetails }) {
  const report = scan.posture
  const ai = useMutation({ mutationFn: () => api<{ answer: string; recommendations: { reason: string }[] }>('/scans/' + scan._id + '/posture', 'POST', {}) })
  if (!report) return null
  const text = [scan.repository.name, scan.revision || scan._id, new Date(report.createdAt).toLocaleString(),
    report.summary, ...report.coverage, ...report.recommendations, ...(ai.data ? ['AI assessment', ai.data.answer, ...ai.data.recommendations.map(i => i.reason)] : [])].join('\n\n')
  return <Panel title="Security posture" description={report.reconstructed ? "Local assessment using current findings and this scan’s coverage" : "Local report at scan completion"} action={<a href={'data:text/plain;charset=utf-8,' + encodeURIComponent(text)} download={'shieldops-' + scan._id + '.txt'}>Download report</a>}>
    <div className="finding-details">
      <p>{report.summary}</p>
      <ol className="list-decimal pl-5">{report.recommendations.map(item => <li key={item}>{item}</li>)}</ol>
      {!!report.order?.length && <details>
        <summary>Suggested remediation order</summary>
        <p>Ranked by severity, current credential exposure and supporting evidence. Imports alone cannot establish runtime reachability.</p>
        <ol className="list-decimal pl-5">{report.order.map(item => {
          const finding = scan.findings.find(row => row.fingerprint === item.fingerprint)
          return <li key={item.fingerprint}>{finding?.severity} · {finding?.rule} · {item.confidence}
            <p>{item.evidence.join(' · ')}</p><p>{finding?.remediation}</p></li>
        })}</ol>
      </details>}
      <details><summary>Scanner coverage</summary>{report.coverage.map(line => <p key={line}>{line}</p>)}</details>
      {scan.aiEnabled && <section className="assistant">
        <p>Optional AI assessment sends this scan’s severity counts, scanner results and risk categories to your model. No code or file names are included.</p>
        <Button type="button" disabled={ai.isPending} onClick={() => ai.mutate()}>{ai.isPending ? 'Assessing…' : 'Generate AI security report'}</Button>
        <ErrorMessage error={ai.error}/>
        {ai.data && <><p className="whitespace-pre-wrap">{ai.data.answer}</p>{ai.data.recommendations.map((item,i) => <p key={i}>{item.reason}</p>)}</>}
      </section>}
    </div>
  </Panel>
}
