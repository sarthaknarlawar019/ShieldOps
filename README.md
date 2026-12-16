# ShieldOps

ShieldOps gives each account a private DevSecOps workspace. It queues defensive scans of GitHub repositories and local source folders, records findings and remediation decisions, and generates PDF reports and CycloneDX SBOMs. The signed-out Overview shows labeled sample data.

### GitHub access

Public repositories work anonymously. For one private repository, register its exact owner and name, then select it and copy the ShieldOps ID from the `repository` query parameter. The operator can set `SHIELDOPS_GITHUB_REPOSITORY_ID` to that ID and `SHIELDOPS_GITHUB_TOKEN` to a fine-grained token with read-only Contents access to that GitHub repository in the root `.env`. Run `docker compose up -d worker` and retry inspection. Keep the token out of repository URLs and logs. Other registrations use anonymous access, even for the same GitHub URL.

Leave the branch blank to use the remote default. Inspection fetches the latest commit only. Scans still fetch branch history. For other Git hosts, use a local checkout in the account's source directory.

## Full Docker deployment

Install Node.js 22.12 or later and Docker Desktop with Docker Compose v2. Start Docker Desktop in Linux container mode and run these commands from the `ShieldOps` root:

```powershell
node scripts/init.mjs
docker compose up -d --build --wait
```

Open `http://127.0.0.1:8080`. Nginx serves the production frontend and proxies `/api` on the same origin. Choose **Sign up** with an email and a password of at least 12 characters, or choose **Log in** with the operator credentials in the root `.env`. Local sign-up requires no invitation code. Each account, including the operator, can access only its own records.

The initializer preserves existing credentials and fills missing values. Keep `.env` private. Set `DOCKER_WEB_PORT` to change the published loopback port. Keep `SECURE_COOKIES=false` for local HTTP. For a deployment behind an HTTPS reverse proxy, set `SECURE_COOKIES=true` and set `PUBLIC_URL` to the browser-facing URL so report links use the correct origin. With secure cookies enabled, sign-up defaults to invitation mode when `SIGNUP_CODE` is set and is disabled otherwise. Set `SIGNUP_MODE=invite` to require the code explicitly, or `SIGNUP_MODE=disabled` to prevent account creation. See the [environment example](.env.example).

The API, MongoDB and Redis use private Docker networks and service names. The scanner worker uses MongoDB and Redis directly and has outbound access for public repositories and scanner databases. Docker volumes retain MongoDB, Redis and Trivy's cache.

### Status, logs and shutdown

```powershell
docker compose ps
Invoke-RestMethod http://127.0.0.1:8080/api/health
docker compose logs --tail 100 frontend api mongo redis worker
docker compose down
```

Expect five healthy services and `status: ok`, `mongo: true`, and `redis: true` from the health endpoint. The shutdown command retains the named volumes. Shut down the full stack before switching to the Windows development commands below, which use the same Compose project and data.

### Troubleshooting

- **Published port is unavailable.** Set a free `DOCKER_WEB_PORT` in `.env`, rerun the startup command, and use the new port in your browser.
- **Nginx returns 502 or API health returns 503.** Check `docker compose ps` and the frontend, API, MongoDB and Redis logs. If the API rejected its environment settings, run `node scripts/init.mjs` and rerun the startup command.
- **Login or sign-up fails.** Check the account credentials or review `SIGNUP_MODE` in `.env`. Recreate the API through `docker compose up -d --wait` after editing settings. Keep the browser on one hostname throughout the session.
- **The first Trivy scan takes longer.** The worker downloads the vulnerability database into its named cache volume. Use `docker compose logs -f worker` to follow worker logs.

Add a public source as `owner/repository`, or put a new source tree in `repositories/.accounts/<account>/<folder>` (the Add form shows the account directory) and register it as a **Local folder**. Queue a scan from **Scan center**. To scan a Docker image, export it with `docker image save` and place it at `repositories/.shieldops-images/<repository-id>/image.tar`. Create the directory first and use `docker image save -o repositories/.shieldops-images/<repository-id>/image.tar IMAGE:TAG`. Select **Inspect again** after placing the file. Dockerfile checks use Trivy independently. This works with GitHub and local repositories. The worker also accepts `image.tar` at the source root. The archive size limit is 256 MiB.

On startup the API creates a unique owner and source index before retiring the old global source index. Existing records keep their owner email, scans and original local paths. The API binds existing records to immutable account IDs when the local account matches or the account predates registration. The configured operator retains records under the operator email unless there is an account conflict. Unconfirmed records stay hidden until an administrator verifies ownership and sets both the normalized owner email and the matching ownerId string. Keep operator email and account identities stable. The operator uses `.accounts/operator` for new local registrations. Only an owner can delete a repository by entering its name in the confirmation dialog. Wait for queued or running scans and reports to finish first. Deletion removes ShieldOps scans, findings, reviews and reports for that repository and keeps a deletion audit record. Source files and Git history stay intact.

On **Secrets**, choose a repository and a Gitleaks scan to see status, coverage, redacted findings and their history. A partial scan can still contain a completed Gitleaks result. Directory scans typically omit per-finding Git commits. Reviewers can record approval or time-limited risk acceptance using predefined reasons. Credential rotation and any Git history cleanup are performed outside ShieldOps.

## Windows development setup

Install Node.js 22.12 or later and Docker Desktop with Docker Compose v2. Start Docker Desktop in Linux container mode and open PowerShell in the `ShieldOps` project root.

```powershell
npm.cmd ci
node scripts/init.mjs
docker compose config --quiet
docker compose -f compose.yaml -f compose.dev.yaml config --quiet
docker compose -f compose.yaml -f compose.dev.yaml up -d --build --wait mongo redis worker
```

The initializer creates `.env` or fills empty credential settings while preserving existing credentials. The root [environment example](.env.example) lists supported settings. Keep the generated `.env` private. The Windows API connects to MongoDB at `127.0.0.1:27018` and Redis at `127.0.0.1:6379`. The scanner worker uses `mongo:27017` and `redis:6379` inside Docker, and reads local sources from the read-only `repositories` mount.

Open a second PowerShell terminal in `ShieldOps\backend`:

```powershell
npm.cmd start
```

Open a third PowerShell terminal in `ShieldOps\frontend`:

```powershell
npm.cmd run dev
```

Open `http://127.0.0.1:5173`. Use **Log in** with `OPERATOR_EMAIL` and `OPERATOR_PASSWORD` from the root `.env`, or **Sign up** with your email and a password of at least 12 characters. To disable account creation, set `SIGNUP_MODE=disabled` and restart the API.

### Verify and stop

From the `ShieldOps` root:

```powershell
docker compose -f compose.yaml -f compose.dev.yaml ps
Invoke-RestMethod http://127.0.0.1:3001/api/health
Invoke-RestMethod http://127.0.0.1:5173/api/health
```

Compose should report MongoDB, Redis, and the worker as healthy. Both HTTP requests should return `status: ok`, `mongo: true`, and `redis: true`. The second request verifies Vite's API proxy.

Press Ctrl+C in the API and frontend terminals. From the project root, stop the containers while retaining data:

```powershell
docker compose -f compose.yaml -f compose.dev.yaml down
```

### Troubleshooting

- **Port in use.** Use the root `.env` to change `SHIELDOPS_PORT`, `DEV_FRONTEND_PORT`, `DEV_MONGO_PORT`, or `DEV_REDIS_PORT`. Restart the affected processes. The Vite proxy reads `SHIELDOPS_PORT` at startup. If you explicitly set `MONGO_URL` or `REDIS_PORT`, keep the override aligned with the Windows-side port.
- **API unavailable or health returns 503.** Confirm the API terminal is running, then use `docker compose -f compose.yaml -f compose.dev.yaml logs --tail 100 mongo redis worker` from the project root. Check that a conflicting Compose API container is stopped if you are switching to native development.
- **Login or sign-up fails.** Check the root `.env` and restart the API after changes. Keep `SECURE_COOKIES=false` for local HTTP. Use the same address in the browser throughout a session because cookies are scoped to the host.
- **Worker is unhealthy.** Check the worker logs and MongoDB and Redis health first. On the first vulnerability scan, allow time for Trivy to download its database into the persistent cache.

## Optional scanners

Docker Scout and SonarQube are disabled by default. Existing scanner selections, worker isolation, and required policy coverage remain independent.

- **Docker Scout**. Set `SCOUT_ENABLED=true`, `DOCKER_SCOUT_HUB_USER`, and `DOCKER_SCOUT_HUB_PASSWORD` (Docker Hub access token) in the root `.env`. Export the selected image to the same `image.tar` used by Trivy image scanning, then select **Docker Scout**. The worker reads the archive without a Docker socket. When both scanners report the same CVE and installed package version in one scan, the policy assessment counts it once and the findings retain both scanner identities.
- **SonarQube** reads an existing shared analysis. Set SONAR_ENABLED=true, SONAR_HOST_URL, SONAR_TOKEN, SONAR_PROJECT_KEY and SONAR_REPOSITORY (the normalized registered source). SONAR_OWNER is the authorized ShieldOps email and defaults to the operator. Give the token Browse access to that project. ShieldOps reads the latest analysis, quality gate and unresolved issues, checks that the analysis stayed stable, and rejects conflicting revision IDs. No source upload or local Sonar scan occurs. Use HTTPS for remote servers.

Apply environment changes with `docker compose up -d --build --wait api worker frontend`. Both options are unchecked by default in Scan center.

## Verification and CI

The GitHub Actions workflow installs dependencies and runs lint, tests and the production build on pushes and pull requests.

From `ShieldOps`:

```powershell
npm.cmd run lint
npm.cmd test
npm.cmd run build
npm.cmd run gate -- http://127.0.0.1:8080 $repositoryId
```

For the isolated frontend, API and worker integration test, build `docker compose build api worker frontend`, then run `$env:SHIELDOPS_INTEGRATION='1'` and `npm.cmd test`. The test uses loopback port 39183, disposable Docker services, generated credentials and a temporary fixture folder.

Set `$repositoryId` to the ID from the Scan center link on the Repositories page or from `GET /api/repositories`. The gate command reads `OPERATOR_PASSWORD` and optional `OPERATOR_EMAIL` from the process environment. Put those values in the CI secret store. The command queues the four core scanners against the registered source and returns exit code 0 only when the gate passes. For commit-specific CI, register a local source backed by that checkout and use a dedicated repository ID. A GitHub source uses the selected branch tip at scan time, or the default branch tip if no branch was selected.

## Scan scope

GitHub scans fetch the selected branch afresh. Local Git folders use committed files at the selected branch or HEAD in an isolated checkout. Commit local changes before scanning. Linked worktrees and external object stores are unsupported. Plain folders use their current files without a revision. Scan history compares the selected revision with the last completed or partial Git snapshot for the same repository ID. Newer and older refer to ancestry. An empty commit can leave the tree unchanged. The comparison stores total counts, up to 50 incoming commit IDs and 100 file changes. Missing objects, including after a branch switch or rewrite, can leave ancestry unknown.

Gitleaks checks both the source snapshot and reachable Git history. Current source, history only and prior evidence are separate exposure labels. Prior evidence means a previously recorded commit observation was absent from this scan. Its absence cannot verify credential rotation. Legacy observations without scope require a rescan. The gate applies the repository threshold to unaccepted historical observations. Approval remains pending while committed evidence persists, even with temporary risk acceptance. A failed selected SBOM or image check leaves coverage incomplete unless a blocking reason takes priority.

ESLint accepts additional enabled built-in rules with simple severity settings from root `.eslintrc.json` or `package.json`. The worker does not load repository code or plugins. Supply dependency lockfiles for Trivy. Scanner outcomes are PASSED, FINDINGS, FAILED, DISABLED and NOT APPLICABLE. PASSED means zero observations for the checks performed. SBOM counts represent components.

## Findings, policy and remediation

- ESLint runs bundled JavaScript and TypeScript rules, Semgrep checks dynamic evaluation in JavaScript, TypeScript and Python and flags interpolated SQL template literals in JavaScript and TypeScript, Trivy scans dependencies and supported infrastructure files, and Gitleaks scans the source snapshot and reachable history of the selected Git commit. Trivy also generates CycloneDX inventories and scans local image archives.
- Findings retain scanner-provided locations when available. The scanner, rule, file and package or source position identify a finding. Changes that move source lines can change a finding’s identity. Lifecycle comparisons use the previous completed result for the same scanner and repository. Failed scanners leave prior findings unresolved. Secret values are excluded from saved records.
- A policy gate fails when an active finding meets the repository severity threshold. An unexpired risk acceptance excludes that finding from the gate. Scan center inspects a snapshot before selection and the worker checks the actual scan snapshot again. Applicable ESLint, Semgrep, Trivy filesystem and Gitleaks checks are required. CycloneDX is recommended for supported manifests. Image analysis is opt-in when an archive exists. Image findings can block the gate. Scout and SonarQube are optional. Legacy scans keep the four original required checks.
- READY requires successful required checks and no blocking findings or outstanding mandatory approvals. BLOCKED identifies failed checks, policy violations or outstanding verification. INCOMPLETE indicates missing coverage. This assessment never deploys code.
- Workspace and repository totals use each scanner's last successful observations, including accepted risks until resolved. Trend points show up to 100 completed scans with finding coverage in queue order. Fixed observations are excluded. Triage tracks the most recent open or closed decision independently of remediation.
- A fix without prior approval appears as Fixed. An approval or explicit verification request moves it to Pending Verification. Request verification from its details and repeat that scanner. A verified finding that reappears returns to pending.
- A developer enters the original and proposed code, reviews the diff and records approval. The developer applies the change in the source repository and queues a verification scan with the same scanner. ShieldOps records verification when a completed result no longer contains that finding. Generate executive, technical or compliance-assessment PDFs from stored scans.

The Compose deployment is intended for a trusted, shared workspace. Workers run as a non-root user with a read-only root and source mount, resource limits, bounded scratch space and fixed scanner arguments. The worker needs network access for public clones and scanner databases. Use an isolated deployment with restricted egress and authenticated data services before onboarding repositories from untrusted tenants. Private GitHub and PR/webhook integration, broad SAST rule packs, automated patch application and distributed multi-tenant scaling are outside this implementation.

## Finding review and optional AI

Use **Vulnerabilities** to review open issues in priority order. Select **View** for scoring reasons and matching observations. Turn off grouping to see every report. The score combines severity, repository policy, available CVSS and exposure evidence, path, image presence, scanner agreement, possible imports and reopened status. It is a ranking heuristic. It does not change policy gates or establish runtime reachability.

Reports with the same CVE, ecosystem, package and version are grouped. Code matches require the same rule, path, location and available revision. Each observation keeps its own approval history. New ESLint scans retain up to 48 hashed package names per file with lint findings. A possible import points to a finding in that file. Check the actual import and version before relying on the link, especially across scans. Up to 20 links are shown per issue.

AI review is optional. Configure a trusted Chat Completions-compatible endpoint that accepts JSON object mode. Set AI_ENDPOINT to the full URL including /v1/chat/completions, AI_MODEL to the model ID and AI_API_KEY if required in .env. For Docker, run:

```sh
docker compose -f compose.yaml -f compose.ai.yaml up -d --build
```

The override gives the API outbound network access. Use HTTPS for remote providers and keep keys on the server. Local development reads the same variables when starting the backend. Leave them empty to disable requests.

Open an unresolved non-secret finding and choose **Approve remediation**. Review the original code field and remove sensitive material. Click **Explain finding** with an empty field or **Explain & suggest patch** with code. This sends scanner metadata, rule text, project languages/frameworks, policy threshold and that field to the provider. Scanner text and snippets may contain private information. Only send data your organization permits. Secret findings are excluded.

If the model returns a patch, load the draft to replace the plan and proposed code. Check the before/after diff, edit, confirm and record approval. ShieldOps stores approved snippets in the review. Choose **Reject proposal** to record rejection and replace the previous decision. The latest review for the finding is retained. Approving or rejecting stores the supplied snippets. No model output runs automatically.

### Read the remediation tracker

The dashboard fraction counts verified records out of all tracked findings, including verification requests. For example, 0/3 means none of three tracked records has a confirmed fix. Open **Remediation** for individual statuses and next actions.

- **APPROVED** records the decision. Approval makes no file changes.
- **APPLIED** records a confirmed write or a developer-reported manual change.
- **FAILED VERIFICATION** means the original scanner completed a later check and still reported the finding. Review the evidence, correct the source and rescan.
- **VERIFIED** requires a successful check that marks the fingerprint fixed. A failed or skipped scanner supplies no verification evidence.
- **AWAITING RESCAN** identifies a verification request for an already fixed finding.

### Apply an approved patch

In Chrome or Edge on localhost or HTTPS, review the visible approved diff, then choose **Apply patch**. Select the correct local checkout and file. ShieldOps checks the reported filename when available and requires one exact match of the approved original text in a UTF-8 file up to 5 MB. Confirm the write. The browser changes only the selected file. It cannot verify which checkout you selected, so check your Git diff. You can also apply manually and record the application. If using GitHub, commit and push to the scanned branch before starting the rescan. Use **Rescan** and follow the verification link. The original scanner must complete successfully and mark the fingerprint fixed. Verification tracks scanner evidence, not the contents of a commit.

### Gemini and repository chat

For Gemini set AI_ENDPOINT=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions and AI_MODEL=gemini-3.5-flash-lite. Put your own key in AI_API_KEY. Check your project's billing and quota in Google AI Studio. Free-tier content may be used for product improvement.

Open **AI assistant** and select a repository. Ask a question or choose **Prioritize issues** or **Generate report**. Download reports as plain text. The server checks ownership and aggregates the latest successful result per scanner. The latest finished scan and its coverage are shown separately. AI receives issue totals and up to 50 ranked summaries including an optional focused issue. Credential findings supply only classification, severity and exposure context. Chat includes up to four previous turns in the current view. Switching repositories or leaving clears the visible conversation. Only send material you are allowed to share with the provider.

## Running the optional scanners locally

Start the built-in SonarQube Community service and ShieldOps with the following PowerShell command.

```powershell
docker compose -f compose.yaml -f compose.ai.yaml -f compose.sonar.yaml up -d --build --wait
```

The server listens on http://127.0.0.1:9000. Finish first-time setup, select the shared project with published results and generate a token with Browse access. Set SONAR_HOST_URL=http://sonarqube:9000, SONAR_ENABLED=true, SONAR_TOKEN, SONAR_PROJECT_KEY, SONAR_REPOSITORY (exact registered source) and SONAR_OWNER (the ShieldOps email). Repeat the command after changing .env. The local embedded database is for development. Use an independently managed server for production.

The worker reads exported Docker archives without Docker socket access. In Scan center, expand **Enable optional container checks** and follow the repository-specific path instructions. Use only a trusted build for the selected repository. Select **Inspect again**. Trivy image and configured Docker Scout appear only with a usable archive. A Scout request uses your Docker Hub account and may share image metadata with Docker.

## Cleaning historical credentials

1. Revoke or rotate the exposed credential with the provider. Remove it from current source, commit, publish if needed and scan the branch. ShieldOps records your attestation. It cannot verify provider revocation.
2. Open **Clean Git History** for a history-only finding. The dialog loads the authenticated repository, branch and scanned revision. Confirm rotation. **Create Backup** captures the selected branch, verifies its Git bundle and checks object integrity. Protect the cleanup-data volume as sensitive. Backup locations follow /home/node/cleanup/<operation-id>/original.bundle. Restrict access and apply a retention policy.
3. **Preview Cleanup** lists the path, the number of commits touching it and up to 100 commit IDs. **Approve and Clean History** rewrites an isolated copy using the worker's pinned git-filter-repo. All historical versions of that path are removed. The current tree is restored exactly. Commit IDs change, signatures may be lost and other branches, tags, forks and clones remain untouched.
4. For GitHub publication, set SHIELDOPS_GITHUB_PUBLISH_ID to the exact ShieldOps repository registration ID and SHIELDOPS_GITHUB_PUBLISH_TOKEN to a repository-specific write token. Keep these only in the worker environment. Use the separate read settings for private clones. Recreate the worker after configuration. A public GitHub registration alone grants no write access. The production local mount stays read-only.
5. Select **Publish Rewritten History** and enter the exact confirmation shown. A lease prevents overwriting a different remote tip. Publication starts full-history Gitleaks verification and the other required checks for the published revision. The original commit must be unreachable and the matching finding absent before **VERIFIED FIXED**. Keep backups secure and coordinate with collaborators.
6. Open the repository dashboard to see the latest deployment status. Current and historical counts reflect detections. Prior records awaiting verification are listed separately and can still block deployment. Each verified remediation counts once across rescans. **CAN DEPLOY** requires complete mandatory checks, no blocking findings and no pending verifications.

**Simulate Historical Cleanup** and **Simulate rescan** run a browser-only example. Closing the dialog discards its sample results. Live scans always use the registered repository.

To test the complete browser workflow, build frontend, API and worker images. With Chrome installed, run npm.cmd test with SHIELDOPS_INTEGRATION=1 and CHECK_CLEANUP=1. Only the disposable test fixture is mounted writable for publication.

## Posture and deployment

The worker uses Python to correlate normalized scanner metadata, import digests and CycloneDX dependencies. Evidence labels describe available support for prioritizing work. Runtime reachability is unverified. Completed, partial and failed scans receive local posture summaries, scanner coverage and recommended actions. Reports for older scans can be reconstructed using current repository observations. Select **Generate AI security report** on a scan to send structured scan metadata to the model. No automatic AI request runs at scan completion. Download the text report while the generated assessment is open.

**CAN DEPLOY** indicates the scan satisfied mandatory policy checks with no outstanding blocking findings or pending verification. It does not initiate deployment. API readiness remains READY for compatible clients.
