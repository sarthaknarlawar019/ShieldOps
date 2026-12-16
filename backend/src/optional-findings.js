const cvePattern = /^CVE-\d{4}-\d{4,}$/i

export function scoutFindings(report) {
  if (report?.version !== '2.1.0' || !Array.isArray(report.runs) || !report.runs.length) {
    throw new Error('Invalid Docker Scout SARIF report.')
  }
  return report.runs.flatMap((run) => {
    const driver = run.tool?.driver
    if (!/^docker scout$/i.test(driver?.name) || !Array.isArray(run.results ?? [])) throw new Error('Invalid Docker Scout SARIF run.')
    const rules = driver.rules || []
    if (!Array.isArray(rules) || (!run.results && rules.length)) throw new Error('Invalid Docker Scout SARIF rules or results.')
    return (run.results || []).flatMap((result) => {
      const matches = Number.isInteger(result.ruleIndex) ? [rules[result.ruleIndex]] : rules.filter((rule) => rule.id === result.ruleId)
      if (matches.length !== 1 || !matches[0] || matches[0].id !== result.ruleId) throw new Error('Invalid Docker Scout vulnerability rule.')
      const { id, properties } = matches[0]
      if (!Array.isArray(properties?.purls) || !properties.purls.length) throw new Error('Docker Scout report did not identify an affected package.')
      const fixedVersion = typeof properties.fixed_version === 'string' && !/^not fixed$/i.test(properties.fixed_version.trim()) ? properties.fixed_version : ''
      return properties.purls.map((purl) => {
        const parts = /^pkg:([^/]+)\/(.+?)@([^?#]+)(?:[?#].*)?$/.exec(purl)
        if (!parts) throw new Error('Invalid Docker Scout package URL.')
        const [, ecosystem, path, encodedVersion] = parts
        const name = decodeURIComponent(ecosystem === 'npm' ? path : path.split('/').at(-1))
        const version = decodeURIComponent(encodedVersion)
        const score = properties['security-severity']
        return {
          rule: id, cve: cvePattern.test(id) ? id.toUpperCase() : undefined,
          packageName: name, installedVersion: version, fixedVersion, packageEcosystem: ecosystem,
          subject: `${name}@${version}`, severity: properties.cvssV3_severity, title: id,
          score: typeof score === 'number' || (typeof score === 'string' && score.trim()) ? Number(score) : undefined,
          evidence: `${name} ${version}`,
          remediation: fixedVersion ? `Upgrade to a supported fixed version (${fixedVersion}).` : 'Review the vendor advisory for an available fix.',
        }
      })
    })
  })
}

export function sonarFindings(report) {
  if (!report || !Array.isArray(report.issues) || typeof report.project !== 'string') {
    throw new Error('Invalid SonarQube issue list.')
  }
  const rank = ['BLOCKER', 'CRITICAL', 'HIGH', 'MAJOR', 'MEDIUM', 'MINOR', 'LOW', 'INFO']
  const severities = { BLOCKER: 'CRITICAL', CRITICAL: 'HIGH', HIGH: 'HIGH', MAJOR: 'MEDIUM', MEDIUM: 'MEDIUM', MINOR: 'LOW', LOW: 'LOW', INFO: 'INFO' }
  return report.issues.map((issue) => {
    if (![issue.key, issue.rule, issue.component].every((field) => typeof field === 'string' && field.trim())) {
      throw new Error('Invalid SonarQube issue identifier or location.')
    }
    const impacts = Array.isArray(issue.impacts) ? issue.impacts : []
    const security = issue.type === 'VULNERABILITY' || impacts.some((impact) => impact.softwareQuality === 'SECURITY')
    const highest = rank.find((severity) => impacts.some((impact) => impact.severity === severity))
    const scope = report.project + ':'
    if (issue.component !== report.project && !issue.component.startsWith(scope)) throw new Error('SonarQube returned issues for a different project.')
    return {
      rule: issue.rule, subject: issue.key, title: issue.rule,
      category: security ? 'sast' : 'code-quality',
      severity: severities[highest || issue.severity] || 'UNKNOWN',
      path: issue.component === report.project ? '' : issue.component.slice(scope.length),
      explanation: issue.message, endLine: issue.textRange?.endLine,
      line: issue.line || issue.textRange?.startLine, column: Number.isInteger(issue.textRange?.startOffset) ? issue.textRange.startOffset + 1 : undefined,
      evidence: `SonarQube issue ${issue.key}`,
      remediation: 'Review this rule in SonarQube and refresh the shared analysis after making the change.',
    }
  })
}
