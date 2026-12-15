# ShieldOps scanner verification

13 December 2026 · Local Windows host and Docker Desktop Linux containers

## What changed

The former GitHub checkout was shallow and the scanner snapshot excluded Git metadata. Local Git scans copied a mutable directory without recording a revision. GitHub now fetches a single branch with history. Local Git scans materialize a selected commit from standalone repository objects and refs in a private checkout. Repository configuration and hooks are excluded. Plain folders still use a fresh copy. Scan details show the source, full revision, branch, snapshot time and comparison totals.

Gitleaks previously used default directory rules only. Common password assignments can fall outside those rules. The original reported commit was unavailable for a before-and-after reproduction. The new integration extends the defaults with quoted assignments and selected unquoted configuration values. It checks both the selected checkout and reachable history, validates reports and exit codes, and retains only normalized observations. A historical credential can remain open after deletion from the tip.

ESLint and Semgrep compare coverage counts against the snapshot inventory. ESLint supports additional simple JSON rule settings and JS/TS module extensions. Semgrep retains the bundled SQL rule and validates locations. Trivy verifies expected target classes and retains affected package versions. CycloneDX generation has separate structural checks and component counts. Optional images are copied into the scan workspace before analysis. Missing and invalid inputs have distinct outcomes.

The old summary derived scanner success from the severity gate. It could call a completed scan with low-severity findings Passed and high-severity findings Failed. New results separate execution, findings and policy. Historical completed results remain readable. Comparisons mark first resolutions separately from previously fixed records. Unique unchanged ESLint and Semgrep source lines can retain identity when moved within a file. Each worker attempt uses an execution ID to guard writes. The Linux worker terminates scanner process groups on cancellation, timeout or excessive output.

## Verified results

The final Node test run passed 17 of 17 tests in 70.6 seconds, with zero failures and zero skips. Both workspace lint commands, the TypeScript and Vite production build, all three application image builds and the HTTP smoke test passed.

| Check | Observed result |
| --- | --- |
| Gitleaks | Detected a synthetic database password in `secrets/config.js` and a committed access token. Environment and placeholder replacements passed. Historical exposure persisted. The dummy value was absent from checked API responses and service logs. |
| ESLint and Semgrep | JS and TS findings persisted. Interpolated SQL produced a HIGH observation at line 2. The parameterized replacement produced zero findings and resolved the previous one. |
| Trivy | Two filesystem findings on the configuration fixture. Zero on the clean dependency smoke fixture. The exported Redis image had 28 observations and blocked readiness. Missing and empty archives returned NOT APPLICABLE and FAILED respectively. |
| SBOM | Two components retrieved, including is-number 7.0.0. Invalid synthetic documents rejected. |
| Freshness | Three exact commit SHAs matched. A selected branch different from local HEAD produced the expected revision and contents. Previous findings remained accessible. |
| Lifecycle and isolation | New, unchanged, fixed, verified, reopened, duplicate and moved-line cases passed. Separate users scanned same-named folders. Cross-account reads and writes were denied. |
| Failures | Empty or malformed reports, conflicting exit status, unavailable executable, timeout and unexpected process exit were rejected. |

## Verification environment

The isolated Compose project runs frontend, API, worker, Redis and a temporary MongoDB. The test mounts backend source read-only and copies the existing Trivy database from a read-only seed. Tests use generated account passwords and synthetic code. They require Git, Docker, Node and a free loopback port 39183. The optional live public repository test was excluded. No production data reset or volume deletion was performed.

```powershell
Set-Location 'C:\Users\Sarthak\Desktop\ShieldOps'
npm.cmd run lint
npm.cmd run build
docker compose build api worker frontend
$env:SHIELDOPS_INTEGRATION = '1'
$env:CHECK_IMAGE = 'redis:7.4-alpine'
$env:CHECK_TRIVY_CACHE = 'shieldops_trivy-cache'
npm.cmd test
Remove-Item Env:SHIELDOPS_INTEGRATION, Env:CHECK_IMAGE, Env:CHECK_TRIVY_CACHE
```

## Scope and limitations

- Local Git scans cover committed files. Uncommitted edits, linked worktrees, submodule contents, external Git object stores and private GitHub sources are outside this test. Branch selection was exercised locally. Remote GitHub fetching was not exercised.
- Findings with ambiguous repeated lines, renamed paths or changed code can receive new identities. A scanner with no applicable files does not verify previous findings. The worker retains the 400-observation limit per tool and rejects excessive output.
- ESLint ignores executable repository configs, plugins and complex options. Coverage counts do not establish complete semantic analysis. Semgrep uses the existing bundled rules. Credential matching is heuristic. Redaction checks cover synthetic values and cannot exclude all sensitive content in arbitrary paths, notes or snippets.
- CycloneDX validation checks structure and supported fields without full schema validation. The Trivy database came from the local cache. Live database outages, forced worker termination and concurrent stress were not simulated.
- Docker Scout and SonarQube remained disabled. Configuration and parsing were unit tested. No separate frontend unit test script exists. Nginx smoke checks cover HTTP and API behavior without browser interaction. PDF generation and download were checked without independent PDF text extraction.

## Changed files

- `backend/src/` — `findings.js`, `inspection.js`, `metrics.js`, `models.js`, `report.js`, `scanners.js`, `secrets.js`, `server.js`, `worker.js`
- `backend/src/scanner-config/` — `eslint.config.mjs`, `gitleaks.toml`
- `backend/test/` — `compose.yaml`, `isolation.test.js`, `metrics.test.js`, `reliability.test.js`
- `frontend/src/` — `api.ts`, `styles.css`, `features/Repositories.tsx`, `features/Sbom.tsx`, `features/ScanDetail.tsx`
- `scripts/smoke.mjs`, `README.md`, `SCANNER-VERIFICATION.md`

## Restart the existing installation

Let active jobs finish before replacing the application containers. The following commands preserve MongoDB, Redis and existing volumes.

```powershell
Set-Location 'C:\Users\Sarthak\Desktop\ShieldOps'
docker compose build api worker frontend
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
docker compose up -d --no-deps --wait api worker frontend
docker compose ps
```
