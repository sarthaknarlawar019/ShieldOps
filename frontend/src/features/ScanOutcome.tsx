import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, type ScanDetails } from '../api'
import { Badge, ErrorMessage } from '../ui'

export function ScanOutcome({ assessment }: Pick<ScanDetails, 'assessment'>) {
  const { exposure, summary, remediation } = assessment
  const leaks = summary.find(item => item.tool === 'gitleaks')
  return <>
    {exposure && leaks && ['FINDINGS', 'PASSED'].includes(leaks.status) && <p>
      Gitleaks · {exposure.unknown ? 'Rescan to classify legacy credentials' : `${exposure.current} current · ${exposure.historical} historical`}
      {!!exposure.prior && ` · ${exposure.prior} prior records awaiting verification`}
    </p>}
    {remediation && <p>Repository remediation · {remediation.verified}/{remediation.verified + remediation.pending} verified</p>}
  </>
}

export function DeploymentSummary({ id }: { id: string }) {
  const { data, error } = useQuery({ queryKey: ['scan', id], queryFn: () => api<ScanDetails>('/scans/' + id) })
  if (error) return <ErrorMessage error={error}/>
  if (!data) return <p>Checking deployment status…</p>
  const { assessment } = data
  return <div className="cleanup-body">
    <div className="repository-actions">
      <Link to={'/scans/' + id}>Deployment status · {data.revision?.slice(0, 12) || id.slice(-8)}</Link>
      <Badge>{assessment.canDeploy ? 'CAN DEPLOY' : assessment.readiness}</Badge>
    </div>
    <ScanOutcome assessment={assessment}/>
    {!assessment.canDeploy && <p>{assessment.reasons[0]}</p>}
  </div>
}
