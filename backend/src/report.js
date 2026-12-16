import PDFDocument from 'pdfkit'
import { scanSummary } from './metrics.js'
import { assess, describeImageOverlap } from './findings.js'
import { config } from './config.js'
import { publicSecretFinding } from './secrets.js'

export const reportFormats = ['executive', 'technical', 'compliance']
const headings = { executive: 'Executive Security Report', technical: 'Technical Vulnerability Report', compliance: 'Compliance Assessment Report' }

export function renderReport({ scan, repository, reviews, format, previous, current }) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 50, info: { Title: headings[format], Author: 'ShieldOps' } })
    const chunks = []
    doc.on('data', (chunk) => chunks.push(chunk))
    doc.on('error', reject)
    doc.on('end', () => resolve(Buffer.concat(chunks)))

    const posture = { ...assess(scan.findings, repository.threshold), ...scanSummary(scan, repository.threshold, reviews, current) }
    doc.fillColor('#087c71').fontSize(12).text('SHIELDOPS')
    doc.fillColor('#10243a').fontSize(24).text(headings[format]).moveDown()
    doc.fontSize(11).text(`${repository.name}  |  ${repository.source}`)
    doc.text(`Scan ${scan._id}  |  ${new Date(scan.createdAt).toISOString()}`)
    if (scan.inventory?.branch) doc.text('Branch ' + scan.inventory.branch)
    doc.text(`Revision ${scan.revision || 'local snapshot'}`).moveDown()
    doc.fontSize(15).text('Security assessment').moveDown(0.4)
    doc.fontSize(11).text(`Policy gate ${posture.gate.toUpperCase()} at threshold ${repository.threshold}.`)
    doc.text('Deployment readiness ' + (posture.canDeploy ? 'CAN DEPLOY' : posture.readiness))
    for (const reason of posture.reasons) doc.text(reason)
    if (posture.exposure.historical) doc.text('Historical credential findings tracked separately: ' + posture.exposure.historical)
    doc.text(Object.entries(posture.counts).map(([severity, count]) => `${severity} ${count}`).join('  |  '))
    doc.text(`Maximum scanner-supplied CVSS v3 score ${posture.maximumCvss ?? 'unavailable'}. The gate uses active severity after unexpired risk acceptances.`)
    doc.text(`CycloneDX components ${scan.sbom?.components?.length ?? 'unavailable'}.`)
    if (previous) doc.text(`Previous ${new Date(previous.createdAt).toISOString()} scan recorded ${previous.findings.filter((finding) => finding.state !== 'fixed').length} active observations. Scanner selection may differ.`)
    if (format === 'compliance') doc.text('Assessment scope covers the configured scanner policy and does not certify external control requirements.')
    doc.moveDown().fontSize(15).text('Scanner coverage').moveDown(0.4)
    for (const result of posture.summary.map((item) => ({ ...scan.results.find((entry) => entry.tool === item.tool), ...item }))) doc.fontSize(11).text(`${result.tool}  |  ${result.status}${result.qualityGate ? `  |  Quality gate ${result.qualityGate}` : ''}${result.error ? `  |  ${result.error}` : ''}`)
    if (format !== 'executive') {
      doc.moveDown().fontSize(15).text('Findings').moveDown(0.4)
      for (const observation of describeImageOverlap(scan.findings)) {
        const finding = observation.scanner === 'gitleaks' ? publicSecretFinding(observation) : observation
        doc.fontSize(11).text(`${finding.severity}  ${finding.title}  (${finding.scanner}, ${finding.state})`)
        doc.fontSize(9).text(`${finding.path || 'Location unavailable'}${finding.line ? `:${finding.line}${finding.column ? `:${finding.column}` : ''}` : ''}`)
        const link = new URL(`/scans/${scan._id}`, config.publicUrl)
        link.searchParams.set('finding', finding.fingerprint)
        doc.text(`ID ${finding.fingerprint}`, { link: link.href, underline: true })
        doc.text('Rule ' + finding.rule)
        if (finding.evidence) doc.text(finding.evidence)
        if (finding.explanation) doc.text(finding.explanation)
        if (finding.commit) doc.text('Commit ' + finding.commit)
        if (finding.example) doc.text('Example with ? placeholders: ' + finding.example)
        if (finding.alsoReportedBy?.length) doc.text(`Also reported by ${finding.alsoReportedBy.map((source) => source === 'image' ? 'Trivy image scanning' : 'Docker Scout').join(', ')}`)
        if (finding.remediation) doc.text(finding.remediation)
        const remediation = reviews.find((review) => review.fingerprint === finding.fingerprint && review.action === 'approve')
        if (remediation) doc.text(`Remediation ${remediation.verifiedScan && finding.state === 'fixed' ? 'verified' : 'approved, verification pending'}`)
        doc.moveDown(0.6)
      }
    }
    doc.end()
  })
}
