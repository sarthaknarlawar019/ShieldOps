export function optionalScannerOptions(env = process.env, source) {
  return {
    scout: env.SCOUT_ENABLED === 'true',
    sonarqube: env.SONAR_ENABLED === 'true' && (source === undefined || source === env.SONAR_REPOSITORY),
  }
}

export function sonarSettings(source, env = process.env) {
  if (!optionalScannerOptions(env).sonarqube || !env.SONAR_HOST_URL || !env.SONAR_TOKEN || !env.SONAR_PROJECT_KEY || !env.SONAR_REPOSITORY) {
    throw new Error('SonarQube is not configured. Set the server URL, token, project key, and authorized repository.')
  }
  if (source !== env.SONAR_REPOSITORY) throw new Error('SonarQube is not enabled for this repository.')
  let base
  try { base = new URL(env.SONAR_HOST_URL) } catch { throw new Error('SonarQube server URL is invalid.') }
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash) {
    throw new Error('SonarQube server URL must be HTTP or HTTPS with no embedded credentials or query.')
  }
  if (!/^[A-Za-z0-9_.:-]{1,400}$/.test(env.SONAR_PROJECT_KEY)) throw new Error('SonarQube project key is invalid.')
  base.pathname = base.pathname.replace(/\/$/, '') + '/'
  return { base, token: env.SONAR_TOKEN, project: env.SONAR_PROJECT_KEY }
}
