import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'

export function remediationOrder(scan) {
  const rows = scan.findings.filter(item => item.state !== 'fixed').map(
    ({ fingerprint, severity, exposure, packageName, installedVersion, packageEcosystem, imports }) =>
      ({ fingerprint, severity, exposure, packageName, installedVersion, packageEcosystem, imports }))
  if (!rows.length) return Promise.resolve([])
  const { components = [], dependencies = [] } = scan.sbom || {}
  return new Promise(resolve => {
    const script = fileURLToPath(new URL('./remediation.py', import.meta.url))
    const child = execFile(process.platform === 'win32' ? 'python' : 'python3', ['-I',script], {
      timeout: 6000, maxBuffer: 65536, windowsHide: true, env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
    }, (error, result) => {
      if (error) return resolve([])
      try { resolve(JSON.parse(result)) } catch { resolve([]) }
    })
    child.stdin.on('error', () => resolve([]))
    child.stdin.end(JSON.stringify({ rows, components, dependencies }))
  })
}
