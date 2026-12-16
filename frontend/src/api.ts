export interface Repository { _id: string; name: string; source: string; kind: 'github' | 'local'; threshold: string; branch?: string; canDelete?: boolean; deletingAt?: string }
export interface Finding {
  scanId?: string; scannedRevision?: string; fingerprint: string; rule: string; scanner: string; category: string; severity: string; title: string; path?: string;
  line?: number; endLine?: number; snippet?: string; explanation?: string; example?: string; column?: number; subject?: string; evidence?: string; remediation?: string; score?: number; state: string; newlyResolved?: boolean; removedFromSource?: boolean; commit?: string; exposure?: 'current' | 'history' | 'prior' | 'unknown' | 'resolved';
  cve?: string; packageName?: string; installedVersion?: string; fixedVersion?: string; alsoReportedBy?: string[];
}
export const exposureLabels = { current: 'Current source', history: 'History only', prior: 'Prior evidence', unknown: 'Rescan for scope', resolved: 'Resolved' }
export interface Scan {
  _id: string; repository: string; status: string; createdAt: string; progress: number; revision?: string; error?: string;
  counts?: { high: number; critical: number; historical?: number };
  inventory?: { changes?: {
    previousRevision?: string; previousBranch?: string; relation: string; ahead?: number; behind?: number; sourceChanged?: boolean;
    commits?: string[]; fileCount?: number; files?: { status: string; from?: string; path: string }[];
  }; source?: string; scannedAt?: string; branch: string; languages: string[]; frameworks: string[] };
  tools: string[]; results: { tool: string; status: string; error?: string; count?: number; phase?: string; qualityGate?: string; analysisId?: string; analyzedRevision?: string; taskId?: string }[];
}
export interface Review {
  status?: string; approvedAt?: string; createdAt?: string; evidenceScan?: string; currentState?: string;
  sourceScan?: string; appliedAt?: string;
  fingerprint: string; action: string; reviewer?: string; updatedAt?: string; decision?: string; note: string; expires?: string; verifiedScan?: string; original?: string; proposed?: string;
}
export interface ScanDetails extends Omit<Scan, 'repository'> {
  issues: { fingerprint: string; score: number; reasons: string[]; members: string[]; links: string[] }[]; aiEnabled: boolean;
  repository: Repository; findings: Finding[]; reviews: Review[];
  posture?: { order?: { fingerprint: string; confidence: string; evidence: string[] }[]; reconstructed?: boolean; summary: string; recommendations: string[]; coverage: string[]; createdAt: string };
  assessment: { remediation?: { verified: number; pending: number }; canDeploy: boolean; exposure?: { prior?: number; current: number; historical: number; removed: number; unknown: number }; readiness: string; reasons: string[]; summary: { tool: string; status: string; level: string; reason?: string }[]; gate: string; maximumCvss: number | null; counts: Record<string, number> };
}
export interface Report { _id: string; scan: string; format: string; status: string; createdAt: string; error?: string }
export interface Component {
  'bom-ref'?: string; name: string; version?: string; type?: string; purl?: string;
  licenses?: { license?: { id?: string; name?: string }; expression?: string }[];
}
export interface Sbom { components?: Component[]; dependencies?: { ref: string; dependsOn?: string[] }[] }

export class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}

export async function api<T>(path: string, method = 'GET', data?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method,
    headers: data === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: data === undefined ? undefined : JSON.stringify(data),
  })
  const json = await response.json().catch(() => null)
  if (!response.ok) throw new ApiError(response.status, json?.error || 'The ShieldOps API is unavailable')
  return json as T
}

export const shortDate = (value: string) => new Date(value).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
export const scanActive = (scan: { status: string }) => ['queued', 'running'].includes(scan.status)
export const labels: Record<string, string> = { eslint: 'ESLint', semgrep: 'Semgrep', trivy: 'Trivy', gitleaks: 'Gitleaks', sbom: 'CycloneDX SBOM', image: 'Container image', scout: 'Docker Scout', sonarqube: 'SonarQube', executive: 'Executive', technical: 'Technical', compliance: 'Compliance' }
