import { useEffect, useId, useRef, useState } from 'react'
import { FlaskConical } from 'lucide-react'
import { Button } from '../ui'

const stages = [
  { name: 'Backup', activity: 'Checking the backup…', duration: 1400 },
  { name: 'History cleanup', activity: 'Rewriting the sample history…', duration: 2200 },
  { name: 'Gitleaks rescan', activity: 'Scanning the sample commits…', duration: 2600 },
  { name: 'Verification', activity: 'Comparing sample findings…', duration: 1500 },
]

// This example deliberately has no repository, scan, API or query-cache access.
export function HistoricalCleanupDemo() {
  const dialog = useRef<HTMLDialogElement>(null)
  const title = useId()
  const [step, setStep] = useState(-1)
  const current = stages[step]
  const finished = step === stages.length
  useEffect(() => {
    if (!current) return
    const timer = window.setTimeout(() => setStep(step + 1), current.duration)
    return () => window.clearTimeout(timer)
  }, [current, step])

  return <>
    <Button type="button" variant="secondary" onClick={() => dialog.current?.showModal()}>
      <FlaskConical size={16} aria-hidden/> Simulate Historical Cleanup
    </Button>
    <dialog className="delete-dialog cleanup-dialog" ref={dialog} aria-labelledby={title}
      onClose={() => setStep(-1)}>
      <div className="demo-label">SIMULATED</div>
      <div className="cleanup-body">
        <h2 id={title}>Historical cleanup demo</h2>
        <p>This example uses one sample finding. No Git operations or scans run. Your findings, remediation records and deployment readiness stay unchanged.</p>
        {step < 0 ? <strong>Start the simulation?</strong> : <>
          <ol className="demo-stages">
            {stages.map(({ name }, index) => <li key={name} aria-current={index === step ? 'step' : undefined}>
              <span>{index + 1}. {name}</span>
              <span>{index < step ? 'Complete' : index === step ? 'In progress' : 'Waiting'}</span>
            </li>)}
          </ol>
          <div role="status" aria-live="polite">
            {finished ? <div className="demo-result">
              <strong>SIMULATED · Example result</strong>
              <div>Gitleaks · 0 current · 0 historical</div>
              <div>Historical Findings: 0</div>
              <div>Remediation Progress: 1/1</div>
              <div>SIMULATED deployment · CAN DEPLOY if all other checks pass and no blockers remain.</div>
              <p>No security fix was verified. Closing this demo discards the result.</p>
            </div> : <p>SIMULATED · Step {step + 1} of {stages.length} · {current.activity}</p>}
          </div>
        </>}
        <div className="repository-actions justify-end">
          <Button type="button" variant="secondary" onClick={() => dialog.current?.close()}>
            {finished ? 'Close demo' : current ? 'Stop simulation' : 'Cancel'}
          </Button>
          {step < 0 && <Button type="button" onClick={() => setStep(0)}>Start simulation</Button>}
          {finished && <Button type="button" onClick={() => setStep(2)}>Simulate rescan</Button>}
        </div>
      </div>
    </dialog>
  </>
}
