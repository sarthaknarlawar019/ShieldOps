import { createHash } from "node:crypto";
import { scoutFindings, sonarFindings } from "./optional-findings.js";

// Read legacy scans without rewriting historical records.
export const successfulChecks = ['PASSED', 'FINDINGS', 'completed']
export const severities = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFO",
  "UNKNOWN",
];
export const tools = [
  "eslint",
  "semgrep",
  "trivy",
  "gitleaks",
  "sbom",
  "image",
  "scout",
  "sonarqube",
];
export const severityRank = (severity) => severities.indexOf(severity);
export const hasGateCoverage = (scan) =>
  ['completed', 'partial'].includes(scan.status) && ['eslint', 'semgrep', 'trivy', 'gitleaks'].every((tool) =>
    scan.results.some((result) => result.tool === tool && successfulChecks.includes(result.status)),
  );
const normalizeSeverity = (value) =>
  ({ ERROR: "HIGH", WARNING: "MEDIUM", INFORMATIONAL: "INFO" })[value] ||
  (severities.includes(value) ? value : "UNKNOWN");
const clip = (value, size = 600) =>
  typeof value === "string" ? value.slice(0, size) : "";
const location = (value) => {
  const path = clip(value).replaceAll("\\", "/").replace(/^\.\//, "");
  return /^(?:\/|[A-Za-z]:)|(?:^|\/)\.\.(?:\/|$)/.test(path) ? "" : path;
};

// Keep only a digest for matching a moved observation. Never store the
// surrounding source line as part of its identity.
function sourceKey(value) {
  return value?.trim() ? createHash('sha256').update(value.trim()).digest('hex') : undefined
}

export function packageKey(name) {
  return sourceKey(name)?.slice(0, 24)
}

// Retain only bounded import digests from files already in the ESLint report.
function importKeys(source = '') {
  const keys = new Set()
  for (const [, name] of source.matchAll(/(?:\bfrom\s+|\bimport\s*|\brequire\s*\(\s*)['"]((?:@[\w.-]+\/)?[\w-][\w.-]*)(?:\/[^'"]*)?['"]/g)) {
    keys.add(packageKey(name))
    if (keys.size === 48) break
  }
  return [...keys]
}

function normalize(scanner, item) {
  const path = location(item.path);
  const rule = clip(item.rule, 220);
  const line =
    Number.isSafeInteger(item.line) && item.line > 0 ? item.line : undefined;
  const column =
    Number.isSafeInteger(item.column) && item.column > 0
      ? item.column
      : undefined;
  const subject = clip(item.subject, 280);
  const fingerprint = createHash("sha256")
    .update(JSON.stringify([scanner, rule, path, subject || (scanner === 'gitleaks' && item.commit ? [item.originLine || line, column, item.commit] : [line, column])]))
    .digest("hex");
  return {
    fingerprint,
    ...(scanner === 'gitleaks' && { exposure: item.exposure }),
    ...(item.imports?.length && { imports: item.imports }),
    ...(item.sourceKey && { sourceKey: item.sourceKey }),
    scanner,
    rule,
    category: ["image", "scout"].includes(scanner) ? "container" : item.category || scanner,
    severity: normalizeSeverity(item.severity),
    title: clip(item.title) || rule,
    path,
    line,
    column,
    subject,
    evidence: clip(item.evidence),
    ...(item.explanation && { explanation: clip(item.explanation) }),
    ...(item.example && { example: clip(item.example) }),
    ...(item.snippet && { snippet: clip(item.snippet) }),
    ...(line && Number.isSafeInteger(item.endLine) && item.endLine > line && { endLine: item.endLine }),
    remediation: clip(item.remediation),
    ...(["image", "scout", "trivy"].includes(scanner) && {
      cve: clip(item.cve, 40) || undefined,
      packageName: clip(item.packageName, 200) || undefined,
      installedVersion: clip(item.installedVersion, 120) || undefined,
      fixedVersion: clip(item.fixedVersion, 300) || undefined,
      packageEcosystem: clip(item.packageEcosystem, 32) || undefined,
    }),
    ...(scanner === "gitleaks" && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(item.commit || "") ? { commit: item.commit } : {}),
    ...(item.vector?.includes('/AV:N/') && { networkVector: true }),
    ...(item.vector?.includes('/PR:N/') && { noPrivileges: true }),
    score:
      typeof item.score === "number" && item.score >= 0 && item.score <= 10
        ? item.score
        : undefined,
  };
}

export function parseFindings(scanner, data) {
  let items;
  switch (scanner) {
    case "eslint":
      if (!Array.isArray(data) || !data.length || data.some(file => !file.filePath || !Array.isArray(file.messages) ||
        file.messages.some(message => message.fatal || !Number.isSafeInteger(message.line) || message.line < 1 || !message.ruleId || ![1, 2].includes(message.severity)))) throw new Error("Invalid ESLint report")
      items = data.flatMap((file) => {
        const lines = file.source?.split(/\r?\n/)
        return file.messages.map((message, index) => ({
          imports: index === 0 ? importKeys(file.source) : undefined,
          category: "code-quality",
          sourceKey: sourceKey(lines?.[message.line - 1]),
          rule: message.ruleId || "parse-error",
          path: file.filePath.replace(/^\/work\/source\//, ""),
          line: message.line,
          endLine: message.endLine,
          explanation: "Review this ESLint rule at the reported source location.",
          column: message.column,
          title: message.ruleId || "JavaScript parser error",
          severity: message.severity === 2 ? "MEDIUM" : "LOW",
          remediation: ({
            'no-debugger': 'Remove the debugger statement before shipping.',
            'no-unreachable': 'Remove unreachable statements or correct the preceding control flow.',
            'no-dupe-keys': 'Rename or remove duplicate keys to prevent overwriting values.',
            'no-unsafe-finally': 'Move control flow outside finally so it cannot mask a return or exception.',
          })[message.ruleId] || 'Review the ESLint rule and correct the affected code.',
        }))
      });
      break;
    case "semgrep":
      if (!Array.isArray(data.results) || data.errors?.length)
        throw new Error("Semgrep reported analysis errors");
      items = data.results.map((item) => ({
        category: "sast",
        sourceKey: sourceKey(item.sourceText),
        path: item.path.replace(/^\/work\/source\//, ""),
        rule: item.check_id,
        line: item.start?.line,
        column: item.start?.col,
        severity: item.extra?.severity,
        endLine: item.end?.line,
        title: item.extra?.metadata?.title || item.extra?.message,
        explanation: item.extra?.metadata?.title && item.extra.message,
        example: item.extra?.metadata?.example,
        snippet: item.snippet,
        remediation:
          item.extra?.metadata?.remediation || item.extra?.fix || item.extra?.message ||
          "Review the rule guidance and validate the change with a rescan.",
      }));
      break;
    case "gitleaks":
      if (!Array.isArray(data) || data.some(row => !row || !/^[\w.-]{1,220}$/.test(row.RuleID || '') ||
        typeof row.File !== 'string' || !row.File || !Number.isSafeInteger(row.StartLine) || row.StartLine < 1)) throw new Error("Invalid Gitleaks report");
      items = data.map((item) => ({
        category: "secret",
        rule: item.RuleID,
        path: typeof item.File === "string" && !(item.Secret && item.File.includes(item.Secret))
          ? item.File.replace(/^\/work\/source\//, "") : "",
        line: item.StartLine,
        endLine: item.EndLine,
        explanation: 'Anyone with access to this credential may be able to use its permissions.',
        column: item.StartColumn,
        commit: item.Commit,
        originLine: item.originLine, exposure: item.exposure || 'unknown',
        title: item.RuleID,
        severity: "HIGH",
        evidence: "Potential secret detected. Value redacted.",
        remediation:
          "Revoke and rotate the credential, then remove it from the repository and review Git history.",
      }));
      break;
    case "image":
    case "trivy":
      if (!data || data.SchemaVersion !== 2 || !Array.isArray(data.Results) || !data.Results.length ||
          data.Results.some(target => !target || typeof target !== "object" || Array.isArray(target) || (!target.Target && !target.Vulnerabilities && !target.Misconfigurations) || (target.Vulnerabilities !== undefined && (!Array.isArray(target.Vulnerabilities) || target.Vulnerabilities.some(row => !row?.PkgName || !row.InstalledVersion || !severities.includes(row.Severity)))) ||
            (target.Misconfigurations !== undefined && (!Array.isArray(target.Misconfigurations) || target.Misconfigurations.some(row => !row?.ID || !severities.includes(row.Severity))))))
        throw new Error("Invalid Trivy report");
      items = (data.Results || []).flatMap((target) => [
        ...(target.Vulnerabilities || []).map((item) => ({
          category: "dependency",
          path: scanner === "trivy" ? target.Target : "",
          rule: item.VulnerabilityID,
          cve: /^CVE-\d{4}-\d{4,}$/i.test(item.VulnerabilityID) ? item.VulnerabilityID.toUpperCase() : undefined,
          packageName: item.PkgName,
          installedVersion: item.InstalledVersion,
          fixedVersion: item.FixedVersion,
          packageEcosystem: /^pkg:([^/]+)\//.exec(item.PkgIdentifier?.PURL || '')?.[1],
          subject: `${item.PkgName}@${item.InstalledVersion}`,
          severity: item.Severity,
          title: item.Title,
          explanation: item.Description || item.Message,
          vector: item.CVSS?.[item.SeveritySource]?.V3Vector ?? item.CVSS?.nvd?.V3Vector,
          score:
            item.CVSS?.[item.SeveritySource]?.V3Score ??
            item.CVSS?.nvd?.V3Score,
          evidence: `${item.PkgName} ${item.InstalledVersion}`,
          remediation: item.FixedVersion
            ? `Upgrade to a supported fixed version (${item.FixedVersion}).`
            : "Review vendor guidance and available mitigations.",
        })),
        ...(target.Misconfigurations || []).map((item) => ({
          category: "infrastructure",
          path: target.Target,
          rule: item.ID,
          subject: item.CauseMetadata?.Resource,
          line: item.CauseMetadata?.StartLine,
          endLine: item.CauseMetadata?.EndLine,
          severity: item.Severity,
          title: item.Title,
          explanation: item.Description || item.Message,
          remediation: item.Resolution,
        })),
      ]);
      break;
    case "scout":
      items = scoutFindings(data);
      break;
    case "sonarqube":
      items = sonarFindings(data);
      break;
    default:
      throw new Error("Unknown finding source");
  }

  const findings = new Map();
  for (const item of items) {
    if (!item.rule || typeof item.rule !== "string") throw new Error("Invalid scanner rule")
    const finding = normalize(scanner, item);
    const existing = findings.get(finding.fingerprint);
    if (
      !existing ||
      (finding.exposure === "current" && historicalSecret(existing)) ||
      severityRank(finding.severity) < severityRank(existing.severity)
    )
      findings.set(finding.fingerprint, finding);
  }
  return [...findings.values()].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity),
  );
}

function imageKey(finding) {
  if (!["image", "scout"].includes(finding.scanner) || !finding.cve || !finding.packageName || !finding.installedVersion) return null;
  return JSON.stringify([finding.cve.toUpperCase(), finding.packageEcosystem || '', finding.packageName, finding.installedVersion]);
}

export function describeImageOverlap(findings) {
  const sources = new Map();
  for (const finding of findings) {
    const key = imageKey(finding);
    if (!key || finding.state === "fixed") continue;
    if (!sources.has(key)) sources.set(key, new Set());
    sources.get(key).add(finding.scanner);
  }
  return findings.map((finding) => {
    const seen = finding.state !== "fixed" && sources.get(imageKey(finding));
    return seen && seen.size > 1 ? { ...finding, alsoReportedBy: [...seen].filter((scanner) => scanner !== finding.scanner) } : finding;
  });
}

export function historicalSecret(finding) {
  return finding.scanner === 'gitleaks' && ['history', 'prior'].includes(finding.exposure)
}

export function assess(findings, threshold, reviews = [], complete = true) {
  const accepted = new Set(
    reviews
      .filter(
        (review) =>
          review.action === "accept" && new Date(review.expires) > new Date(),
      )
      .map((review) => review.fingerprint),
  );
  const observed = findings.filter(
    (finding) =>
      !accepted.has(finding.fingerprint) && finding.state !== "fixed",
  );
  const unique = new Map();
  for (const finding of observed) {
    const key = imageKey(finding) || finding.fingerprint;
    const previous = unique.get(key);
    if (!previous || severityRank(finding.severity) < severityRank(previous.severity)) unique.set(key, finding);
  }
  const active = [...unique.values()];
  const counts = Object.fromEntries(
    severities.map((severity) => [
      severity,
      active.filter((finding) => finding.severity === severity).length,
    ]),
  );
  const scores = observed.flatMap((finding) =>
    finding.score === undefined ? [] : [finding.score],
  );
  return {
    counts,
    maximumCvss: scores.length ? Math.max(...scores) : null,
    gate: active.some(
      (finding) => severityRank(finding.severity) <= severityRank(threshold),
    )
      ? "fail"
      : complete
        ? "pass"
        : "incomplete",
  };
}

export function compareFindings(previous, current) {
  // Preserve a pre-upgrade review only for the same recorded commit and location.
  current = current.map(row => {
    if (row.scanner !== 'gitleaks' || !row.commit) return row
    const prior = previous.find(item => item.scanner === row.scanner && item.commit === row.commit &&
      item.path === row.path && item.rule === row.rule && item.line === row.line && item.column === row.column && (!item.exposure || item.exposure === 'unknown'))
    return prior ? { ...row, fingerprint: prior.fingerprint, originalFingerprint: row.fingerprint } : row
  })
  const aliases = new Map(previous.filter(item => item.originalFingerprint).map(item => [item.originalFingerprint, item.fingerprint]))
  current = current.map(row => aliases.has(row.fingerprint) ? { ...row, originalFingerprint: row.fingerprint, fingerprint: aliases.get(row.fingerprint) } : row)
  const before = new Map(
    previous.map((finding) => [finding.fingerprint, finding]),
  );
  // Exact fingerprints take priority. Only transfer identity for unambiguous
  // moves within the same file and rule, preserving pre-upgrade reviews.
  const positions = new Set(current.map(item => item.fingerprint))
  function uniqueSources(rows) {
    const index = new Map()
    for (const row of rows) {
      if (!row.sourceKey) continue
      const key = JSON.stringify([row.scanner, row.rule, row.path, row.sourceKey])
      index.set(key, index.has(key) ? null : row)
    }
    return index
  }
  const candidates = uniqueSources(previous)
  const moved = new Map()
  for (const [key, row] of uniqueSources(current)) {
    const prior = candidates.get(key)
    if (row && prior && !positions.has(prior.fingerprint) && !before.has(row.fingerprint)) {
      moved.set(row.fingerprint, prior.fingerprint)
    }
  }
  current = current.map(row => moved.has(row.fingerprint) ? { ...row, fingerprint: moved.get(row.fingerprint) } : row)
  const seen = new Set(current.map((finding) => finding.fingerprint));
  return [
    ...current.map((finding) => {
      // Scope comes from this scan's paired reports, even on the first or a legacy scan.
      if (historicalSecret(finding)) return { ...finding, state: 'removed', removedFromSource: true }
      const prior = before.get(finding.fingerprint)
      const reopened = prior && (prior.state === 'fixed' || historicalSecret(prior))
      return { ...finding, state: !prior ? 'new' : reopened ? 'reopened' : 'unchanged' }
    }),
    ...previous
      .filter((finding) => !seen.has(finding.fingerprint))
      .map((finding) => finding.scanner === 'gitleaks' && finding.commit && finding.state !== 'fixed'
        ? { ...finding, exposure: 'prior', state: 'removed', newlyResolved: false, removedFromSource: true }
        : { ...finding, state: "fixed", newlyResolved: finding.state !== "fixed" }),
  ];
}
