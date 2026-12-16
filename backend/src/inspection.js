import { optionalScannerOptions, sonarSettings } from './optional-scanners.js'

export function recommendations(inventory, repository, env = process.env) {
  const { languages, manifests, infrastructure, git, archive, files } = inventory
  const javascript = languages.some((name) => ['JavaScript', 'TypeScript'].includes(name))
  const options = optionalScannerOptions(env, repository.source)
  let sonar = false
  try {
    sonarSettings(repository.source, env)
    sonar = repository.owner === (env.SONAR_OWNER || env.OPERATOR_EMAIL || 'operator@shieldops.local').trim().toLowerCase()
  } catch { /* Report configuration gaps below. */ }
  const scout = options.scout && env.DOCKER_SCOUT_HUB_USER && env.DOCKER_SCOUT_HUB_PASSWORD
  const plan = []
  function add(tool, applies, reason, missing, level = 'Required') {
    plan.push({ tool, level: applies ? level : 'Not Applicable', reason: applies ? reason : missing })
  }
  add('eslint', javascript, 'JavaScript or TypeScript source detected', 'No JavaScript or TypeScript files')
  add('semgrep', javascript || languages.includes('Python'), 'Source matches bundled JS, TS or Python rules', 'No source matches bundled rules')
  add('trivy', manifests.length || infrastructure.length, [manifests.length && 'Dependencies: ' + manifests.join(', '), infrastructure.length && 'Configuration: ' + infrastructure.join(', ')].filter(Boolean).join(' / '), 'No supported dependency or infrastructure files')
  add('gitleaks', files || git, git ? 'Check the selected commit and its Git history' : 'Check source files for exposed credentials', 'No source files')
  add('sbom', manifests.length, 'Generate CycloneDX from ' + manifests.join(', '), 'No supported dependency manifests', 'Recommended')
  add('image', archive || inventory.archiveError, 'Scan the exported image for vulnerabilities', 'Optional image scan skipped. No usable image archive detected.', 'Optional')
  if (scout) add('scout', archive || inventory.archiveError, 'Docker Scout is configured for image analysis', 'No usable image.tar', 'Optional')
  else plan.push({ tool: 'scout', level: 'Disabled', reason: 'Optional Docker Scout integration is not configured' })
  if (sonar) add('sonarqube', true, 'Read existing issues and quality gate from the shared SonarQube project', 'No shared analysis', 'Optional')
  else plan.push({ tool: 'sonarqube', level: 'Disabled', reason: env.SONAR_ENABLED !== 'true' ? 'SonarQube is off.' : !env.SONAR_PROJECT_KEY || !env.SONAR_REPOSITORY || !env.SONAR_HOST_URL || !env.SONAR_TOKEN ? 'Set SONAR_PROJECT_KEY, SONAR_REPOSITORY, SONAR_HOST_URL and SONAR_TOKEN in .env.' : 'Check SonarQube source, owner, URL and project key for this repository.' })
  return plan
}
