# SupplyShield Observatory • Implementation and verification

## What changed

| Area | Evidence and behavior |
| --- | --- |
| Overview | Latest completed snapshots for active projects, severity arcs scaled to the peak count, project filter, inventory links, risk comparison and activity |
| Navigation | Shared rail, responsive destination search, Ctrl/Command+K, light and dark themes, bundled fonts, reduced motion |
| Projects | Archive with retained history, project-specific upload for subsequent releases, rescan through scan details |
| Scanner | Repository, ZIP and SBOM inputs, structural inventory validation, duplicate guard for active projects, saved browser preferences |
| Execution | Persisted events, stage times, log copying, SSE with polling fallback, cancellation, worker lease recovery, retries with new IDs |
| Security Journey | Search, project, branch, status and date filters, timeline and table, first completed baseline, comparison selectors, JSON export and browser printing |
| Dependency Universe | Three.js vectors projected onto canvas without a WebGL requirement, ecosystem clusters, directional edges, severity and depth encoding, 2D and table views, package inspection, verified paths, filter and focus controls |
| Executive Intelligence | Project matrix, time series, fix availability flow, concentration treemap, license distribution, remediation intervals, recommended actions, JSON and browser print/PDF |
| Findings | Linked filters, keyboard investigation, aliases, CVSS, safe HTTP(S) references, triage and recent audit history |
| Licenses | Lockfile declarations, existing Syft and ScanCode evidence, policy reasons, unknown and uninspected filters |
| SBOM and reports | Scan-specific archive links, inventory export and component hashes, improved JSON report bundle, CSV formula escaping, HTML, JSON and CSV downloads |
| Settings | Browser scan defaults and theme, persisted license policy and risk weights, health checks |

The original live page and localhost served the same JavaScript bundle during the initial read-only comparison. The existing Go API, PostgreSQL, asynchronous queue, worker, scanner binaries and React routes were retained. NexMind's graph canvas and camera pivot implementation informed the separation between a one-time focus motion and free navigation. SupplyShield's graph is implemented independently.

## Intelliward reconciliation

Original scan `2a5a1cc8-f5e9-4c79-aece-1eb0ce30db34`. Verification rescan `762a986c-6c6e-412b-9402-7e45318980e2` in an isolated database. Both resolved commit `39b8d65728333a0cb73a7d5288b94276d38728ac`.

| Measure | Original | Verification rescan |
| --- | ---: | ---: |
| Syft components / relationships | 75 / 66 | 75 / 66 |
| OSV package entries / raw matches | 370 / 241 | 370 / 241 |
| Normalized components / findings | 357 / 207 | 357 / 207 |
| Direct / transitive / unclassified | 0 / 357 / unrecorded | 29 / 43 / 285 |
| Allowed / review / unknown / uninspected license records | 50 / 1 / 306 / unrecorded | 254 / 2 / 25 / 77 |
| Vulnerability / license / metadata points | 1577.5 / 306 / 15 | 1716.88 / 25 / 15 |
| Capped risk and grade | 100 F | 100 F |

Syft enumerates SBOM components by reference. OSV enumerates package entries across manifests. The rescan contained 350 distinct OSV ecosystem/name/version keys. The union kept 75 Syft components and added 282 missing keys, comprising 205 npm and 77 PyPI packages. The 66 source relationships describe a subset of the inventory. The graph also connects the project to packages with direct evidence.

The occurrence fingerprint uses primary advisory, ecosystem, package and installed version. Of 207 keys on the rescan, 173 occurred once and 34 twice. All repeats were PyPI. Of those 34, 32 used one manifest path and two used two paths. The baseline stored 205 distinct primary advisories across 207 occurrences. Alias equivalence is not inferred. The original pre-deduplication records were unavailable. The rescan counts come from the new worker's retained OSV match artifact.

Originally, direct classification depended on SBOM root references. Every Intelliward depth was null. The old worker treated every false direct flag as transitive. The new worker uses root links, npm manifest and lockfile declarations, and exact Python requirements where a package can be identified. Breadth-first traversal assigns reachable depth. Missing evidence stays unclassified. Python requirements exported from a full environment may include indirect packages. Manifest declarations are evidence of inclusion, not proof of runtime reachability.

The original license deduplication key could merge source and package evidence across components. The rescan retained 75 Syft records, 205 lockfile declarations, 77 uninspected records and one ScanCode source-file record. Unknown means no conclusive policy classification. Uninspected records are excluded from the unknown-license penalty. Missing metadata may still contribute. A change in scanner coverage or rule version does not demonstrate a code fix.

Default severity weights are 20, 10, 4, 1 and 1 for critical through unknown. Multiply each active occurrence by 1.25 if direct and 1.15 if no fix is recorded. Resolved and false-positive triage states are excluded from scoring. A recurring resolved finding reopens on rescan. Denied, restricted and unknown license records contribute 12, 6 and 1. Each component missing license, PURL or version contributes 0.5 up to 15. The final score caps at 100. Grades A, B, C, D and F start at 0, 20, 40, 60 and 80. The stored policy and weights govern each new result. New scans without vulnerability package coverage or an inventory are unrated.

## Interpreting the views

- The baseline is the earliest completed result, including completed results with warnings. Failed and cancelled attempts remain visible. Dates are local. Charts use completion timestamps. Comparison selectors span all completed scans of the chosen project, independent of timeline filters.
- Findings count affected versions. Journey and remediation analytics group advisory, ecosystem and package across versions. An issue disappears only when no affected version remains in the compared observation. Different GitHub branches, development scopes and known vulnerability coverage failures suppress issue deltas. Time to absence estimates time between observations. It cannot determine the actual remediation date. The review age selector is an analytical threshold, not an organizational SLA.
- Release readiness is an advisory decision based on recorded severity, license policy flags and coverage. It does not enforce a CI gate. The SBOM comparison uses normalized SBOM-derived package identities. A missing edge set is unavailable. License differences include evidence-source changes.
- In the Universe, drag to rotate, Shift-drag to pan, wheel or use controls to zoom. Enter in search focuses the first result. Esc or empty canvas clears selection. Reset camera restores the default view. Filters can hide path members. Branch collapse retains shared children. The graph renders in batches of 1,000 after loading the inventory. Use the table and search for large inventories.

## Upgrade and verification

The existing installation on port 8082 was left running. Testing used a separate Compose project, PostgreSQL copy and artifact copy on loopback port 18082. Test scans and decisions belong to that copy.

1. Restrict external access, drain active jobs and preserve the current environment. Back up PostgreSQL and the artifact volume together before upgrading. Do not replace an existing .env or remove volumes.
2. Configure SUPPLYSHIELD_PASSWORD for optional single-operator API authentication. Empty means unauthenticated. Protect any remote access with TLS and an access gateway. Do not expose the development server or database.
3. During an authorized maintenance window stop the old worker, then rebuild the app from the project root.

```powershell
docker compose stop worker
docker compose up -d --build
docker compose ps
Invoke-RestMethod http://localhost:8082/api/health
```

With authentication enabled, use a signed-in browser or authenticated client for the health request. The API applies embedded migrations 002_history.sql and 003_seal_evidence.sql before worker startup. They add archival state, capture advisory snapshots, backfill the best available legacy metadata and guard completed records. Execution logs and report files can be appended during publication. Triage is separate. Existing scores and counts remain unchanged. Legacy metadata already overwritten before migration cannot be reconstructed. Restore the matched pre-upgrade database, artifacts and images for rollback.

## Tests

- Go tests and vet ran in the Go 1.24 Docker image. The suite includes input validation, ZIP traversal and symlinks, policy evaluation, scoring, manifest classification, invalid inventories, API authentication and origin checks.
- TypeScript, ESLint, eight Vitest tests and the Vite production build passed. Frontend and backend Docker images built. The larger ECharts bundle loads on demand.
- Playwright ran against real PostgreSQL and scanners. Coverage includes dashboard reconciliation, mobile widths, theme persistence, keyboard navigation, camera drag/zoom/clear, package search and table scope, history and comparison export, analytics, investigation, license filtering, five download paths, invalid input, cross-origin writes, ZIP execution, retry, cancellation, archival, SBOM round trip, settings persistence and triage. Write tests require an isolated instance. They create and archive projects and temporarily change policy.
- The automated Chromium survey checked 12 rendered pages against axe WCAG 2 A/AA rules at desktop width. Zero reported violations in those states. All 12 dark mobile views fit a 390-pixel viewport. Local DOMContentLoaded ranged from 15 to 118 ms in this run. That measures navigation only. It excludes full data rendering and scanner latency.

Run frontend checks from the frontend directory with npm ci, npm run lint, npm run typecheck, npm test and npm run build. Install Chromium with npx playwright install chromium. The browser suite expects a populated isolated copy with two completed scans of a project, direct dependencies, findings and downloadable artifacts. Set SS_URL to http://127.0.0.1:18082 and SS_WRITE_TESTS to isolated for npm run e2e. Run node e2e/survey.mjs against that same URL for screenshots and axe results. Run go test ./... and go vet ./... from backend with Go 1.24.

## Remaining scope

No production rollout, remote changes, destructive deletion or automated retention purge. The project removal API now archives. Archive records remain available through Journey. Per-user authentication, organization roles, continuous monitoring, external exploit feeds, package provenance verification, container scanning and full VEX workflows remain outside this implementation. There is no verified registry-age feed for outdated packages. Browser print provides PDF output. There is no dedicated server-side PDF generator. Validation is structural, not full CycloneDX or SPDX schema validation.

The database and artifact volume require independent access control and backups. The demo and original installations share no persistent volumes. No production restore rehearsal, large-portfolio load test, exhaustive interaction audit, full screen-reader assessment, private-repository test, live GitHub token permission audit or comprehensive outage and scanner fault-injection campaign was performed. Long histories currently require multiple paginated finding requests and may hit configured rate limits. The 3D view uses software canvas projection and depth sorting, without GPU instancing.
