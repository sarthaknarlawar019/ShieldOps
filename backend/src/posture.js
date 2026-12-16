import { issues } from './intelligence.js'
import { scanSummary } from './metrics.js'

const steps = {
  gitleaks: 'Rotate exposed credentials, remove committed values and review history.',
  trivy: 'Check fixed dependency versions and correct configuration findings.',
  image: 'Rebuild from a patched base image and rescan the new artifact.',
  scout: 'Review affected image packages and rebuild with supported versions.',
  semgrep: 'Review flagged data flows and add regression tests for the fix.',
  eslint: 'Review flagged code and repeat lint checks after editing.',
  sonarqube: 'Review project issues and the SonarQube quality gate.',
}

export function posture(scan, threshold, reviews, current) {
  const { summary, readiness, reasons } = scanSummary(scan, threshold, reviews, current)
  const ranked = issues(current, threshold)
  const byId = new Map(current.map(f => [f.fingerprint, f]))
  const recommendations = new Set()
  for (const check of summary) {
    if (check.status === 'FAILED' || (check.level === 'Required' && !['PASSED','FINDINGS'].includes(check.status))) {
      recommendations.add('Restore coverage and rerun ' + check.tool + '.')
    }
  }
  if (reasons.some(reason => reason.includes('verification'))) recommendations.add('Check pending remediation records and verify each change with its original scanner.')
  for (const row of ranked) {
    const finding = byId.get(row.fingerprint)
    if (steps[finding.scanner]) recommendations.add(steps[finding.scanner])
  }
  if (!recommendations.size) recommendations.add('Repeat mandatory checks before releasing a new revision.')
  const critical = ranked.filter(row => byId.get(row.fingerprint).severity === 'CRITICAL').length
  return {
    summary: (readiness === 'READY' ? 'Mandatory checks passed' : 'Deployment ' + readiness.toLowerCase()) +
      '. ' + ranked.length + ' open issues across the latest successful checks, including ' + critical + ' critical. Policy threshold ' + threshold + '.',
    coverage: summary.map(check => check.tool + ' · ' + check.status),
    recommendations: [...recommendations], createdAt: new Date(),
  }
}
