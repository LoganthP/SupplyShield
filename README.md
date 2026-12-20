<div align="center">

<img src="assets/banner.svg" alt="SupplyShield. Know every dependency. Secure every release." width="100%"/>

<a href="#-quick-start">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=22&pause=1000&color=6CE0B9&center=true&vCenter=true&width=820&lines=Inventory+every+component+with+Anchore+Syft.;Match+known+vulnerabilities+with+OSV-Scanner.;Collect+license+evidence+with+ScanCode+Toolkit.;Export+CycloneDX+and+SPDX+SBOMs.;One+command%3A+docker+compose+up+--build+-d" alt="Typing animation"/>
</a>

<br/>

<img src="https://img.shields.io/badge/React-18-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React 18"/>
<img src="https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript 5"/>
<img src="https://img.shields.io/badge/Vite-6-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite 6"/>
<img src="https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white" alt="Tailwind CSS 3"/>
<img src="https://img.shields.io/badge/TanStack_Query-5-FF4154?style=for-the-badge&logo=reactquery&logoColor=white" alt="TanStack Query 5"/>
<img src="https://img.shields.io/badge/Apache_ECharts-5-AA344D?style=for-the-badge&logo=apacheecharts&logoColor=white" alt="Apache ECharts 5"/>
<img src="https://img.shields.io/badge/Three.js-0.187-000000?style=for-the-badge&logo=threedotjs&logoColor=white" alt="Three.js"/>
<br/>
<img src="https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.24"/>
<img src="https://img.shields.io/badge/Chi-v5-0B7A62?style=for-the-badge&logo=go&logoColor=white" alt="Chi v5"/>
<img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL 16"/>
<img src="https://img.shields.io/badge/Docker_Compose-v2-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Compose v2"/>
<img src="https://img.shields.io/badge/Nginx-unprivileged-009639?style=for-the-badge&logo=nginx&logoColor=white" alt="Nginx"/>
<br/>
<img src="https://img.shields.io/badge/OSV--Scanner-v2.8.0-4285F4?style=for-the-badge&logo=google&logoColor=white" alt="OSV-Scanner v2.8.0"/>
<img src="https://img.shields.io/badge/Anchore_Syft-1.58.0-0B4F79?style=for-the-badge" alt="Anchore Syft 1.58.0"/>
<img src="https://img.shields.io/badge/ScanCode_Toolkit-33.0.0-F5B453?style=for-the-badge&logoColor=black" alt="ScanCode Toolkit 33.0.0"/>
<img src="https://img.shields.io/badge/CycloneDX-JSON-1B2A41?style=for-the-badge&logo=owasp&logoColor=white" alt="CycloneDX"/>
<img src="https://img.shields.io/badge/SPDX-JSON-4398CC?style=for-the-badge&logo=spdx&logoColor=white" alt="SPDX"/>
<br/>
<img src="https://img.shields.io/badge/Vitest-6E9F18?style=for-the-badge&logo=vitest&logoColor=white" alt="Vitest"/>
<img src="https://img.shields.io/badge/Playwright-2EAD33?style=for-the-badge&logo=playwright&logoColor=white" alt="Playwright"/>
<img src="https://img.shields.io/badge/axe--core-WCAG_2_AA-663399?style=for-the-badge" alt="axe-core WCAG 2 AA"/>
<img src="https://img.shields.io/github/last-commit/LoganthP/SupplyShield?style=for-the-badge&color=0B7A62" alt="Last commit"/>
<img src="https://img.shields.io/github/stars/LoganthP/SupplyShield?style=for-the-badge&color=6CE0B9" alt="Stars"/>

<br/><br/>

[**⚡ Quick Start**](#-quick-start) &nbsp;·&nbsp;
[**✨ Features**](#-features) &nbsp;·&nbsp;
[**🏗️ Architecture**](#️-architecture) &nbsp;·&nbsp;
[**🧰 Tech Stack**](#-tech-stack) &nbsp;·&nbsp;
[**⚙️ Configuration**](#️-configuration) &nbsp;·&nbsp;
[**🔌 API**](#-rest-api) &nbsp;·&nbsp;
[**🛠️ Troubleshooting**](#️-troubleshooting) &nbsp;·&nbsp;
[**📚 Docs**](#-documentation)

</div>

<img src="assets/divider.svg" width="100%" alt=""/>

## 🛡️ About

<img src="assets/logo.svg" align="right" width="128" alt="SupplyShield logo"/>

**SupplyShield** is a self-hosted **Software Composition Analysis (SCA)** and **software supply-chain security observatory**. Point it at a public GitHub repository, a ZIP archive or an existing SBOM, and it runs real, pinned open-source engines (**Google OSV-Scanner**, **Anchore Syft** and **ScanCode Toolkit**) inside an isolated worker. It then correlates their output into one evidence-backed view of your components, vulnerabilities, licenses and risk over time.

Every finding, SBOM component, dependency edge, license detection and dashboard number comes from the submitted source, the scanner outputs and persisted PostgreSQL records. **No fake statistics, no fabricated CVEs, no simulated scans.**

> [!NOTE]
> SupplyShield is a decision-support tool. A scan is evidence about the input and the scanners' coverage at that moment, not a guarantee that a project is secure. Failed or skipped stages are reported as **incomplete**, never as clean.

> [!IMPORTANT]
> The default install binds to **`127.0.0.1:8082`** for private, single-operator use. Before exposing it through any tunnel or network, set `SUPPLYSHIELD_PASSWORD`, put an access gateway and TLS in front of it, and read the [security model](#-security-model).

<br clear="right"/>

<div align="center">
  <img src="docs/screenshots/overview.png" alt="SupplyShield security overview" width="92%"/>
</div>

<br/>

<div align="center">
  <img src="assets/pipeline.svg" alt="Scan pipeline: Queued, Prepare, Detect, SBOM, Vulnerabilities, Licenses, Normalize, Report" width="100%"/>
</div>

<img src="assets/divider.svg" width="100%" alt=""/>

## ✨ Features

<table>
<tr>
<td width="33%" valign="top">

### 🔭 Overview
Latest completed snapshot per active project: severity arcs scaled to the peak count, inventory totals, a project risk table and recent activity.

</td>
<td width="33%" valign="top">

### 🧪 Scanner
Scan a **public GitHub repo**, a **ZIP archive** (chunked uploads up to 128 MiB) or an **SBOM**, with structural validation and a duplicate guard for active projects.

</td>
<td width="33%" valign="top">

### 📡 Live pipeline
Persisted stage events and timings streamed over **Server-Sent Events** (with polling fallback), plus cancellation, retries and worker lease recovery.

</td>
</tr>
<tr>
<td valign="top">

### 🚨 Vulnerabilities
OSV advisories enriched from OSV.dev: aliases, CVSS, fix versions, safe references, linked filters, keyboard investigation and triage with an audit trail.

</td>
<td valign="top">

### 🌌 Dependency Universe
A Three.js-projected canvas (no WebGL needed) with ecosystem clusters, directional edges, severity and depth encoding, plus 2D and table views.

</td>
<td valign="top">

### ⚖️ Licenses
Lockfile declarations, Syft metadata and ScanCode file evidence, with **allowed / review / restricted / denied / unknown / uninspected** states. Unknown is never treated as permissive.

</td>
</tr>
<tr>
<td valign="top">

### 📦 SBOM Studio
Inspect and download **CycloneDX JSON** and **SPDX JSON** per scan, with component hashes, PURLs and inventory export.

</td>
<td valign="top">

### 🧭 Security Journey
Every scan kept as a historical snapshot. Filter by project, branch, status and date, compare any two completed scans, export JSON or print.

</td>
<td valign="top">

### 📈 Executive Intelligence
Project matrix, time series, fix-availability flow, concentration treemap, remediation intervals and recommended actions, all from recorded evidence.

</td>
</tr>
<tr>
<td valign="top">

### 📑 Reports
Self-contained **HTML**, **JSON** and **CSV** reports built only from persisted rows, with CSV formula escaping.

</td>
<td valign="top">

### 🎛️ Settings & policy
Persisted license policy and risk weights, browser scan defaults, light and dark themes, health checks.

</td>
<td valign="top">

### ⌨️ Built for keyboards
`Ctrl+K` / `⌘+K` command palette, reduced-motion support and axe-checked WCAG 2 A/AA pages.

</td>
</tr>
</table>

### 📸 Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/dependencies.png" alt="Dependency Universe"/><p align="center"><b>Dependency Universe</b></p></td>
<td width="50%"><img src="docs/screenshots/vulnerabilities.png" alt="Vulnerabilities"/><p align="center"><b>Vulnerabilities</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/licenses.png" alt="Licenses"/><p align="center"><b>Licenses</b></p></td>
<td><img src="docs/screenshots/sbom.png" alt="SBOM Studio"/><p align="center"><b>SBOM Studio</b></p></td>
</tr>
</table>

<details>
<summary><b>More screenshots</b> (scanner, scan detail, journey, intelligence, projects, reports, settings, mobile)</summary>

<br/>

| Scanner | Scan detail |
| :---: | :---: |
| <img src="docs/screenshots/scan.png" alt="Scanner"/> | <img src="docs/screenshots/detail.png" alt="Scan detail"/> |
| **Security Journey** | **Executive Intelligence** |
| <img src="docs/screenshots/journey.png" alt="Security Journey"/> | <img src="docs/screenshots/intelligence.png" alt="Executive Intelligence"/> |
| **Projects** | **Reports** |
| <img src="docs/screenshots/projects.png" alt="Projects"/> | <img src="docs/screenshots/reports.png" alt="Reports"/> |
| **Settings** | **Mobile (overview · universe)** |
| <img src="docs/screenshots/settings.png" alt="Settings"/> | <img src="docs/screenshots/overview-mobile.png" alt="Mobile overview" width="45%"/> <img src="docs/screenshots/dependencies-mobile.png" alt="Mobile dependency universe" width="45%"/> |

</details>

<img src="assets/divider.svg" width="100%" alt=""/>

## 🏗️ Architecture

Four Docker Compose services on one private bridge network. Only the frontend publishes a port, and only on loopback by default.

```mermaid
flowchart TB
    U(["👤 Browser · http://localhost:8082"])

    subgraph FE["frontend · Nginx unprivileged"]
        SPA["React SPA"]
        RP["/api reverse proxy + SSE"]
    end

    subgraph API["api · Go 1.24 + Chi"]
        H["REST handlers · rate limit · CORS · Basic auth"]
    end

    subgraph WK["worker · Go 1.24"]
        Q["Job claimer · leases · heartbeats"] --> ORC["Scan orchestrator"]
        ORC --> SY["Syft 1.58.0"]
        ORC --> OS["OSV-Scanner v2.8.0"]
        ORC --> SC["ScanCode 33.0.0"]
    end

    subgraph DATA["persistent volumes"]
        DB[("PostgreSQL 16 · scans · findings · job queue")]
        AV[["artifact_data · SBOMs + reports"]]
        WS[["workspace_data · isolated workspaces"]]
    end

    EXT{{"api.osv.dev · api.github.com"}}

    U --> SPA
    U --> RP --> H
    H <--> DB
    Q <--> DB
    WK --> AV
    WK --> WS
    H --> AV
    OS -. enrichment .-> EXT
    ORC -. repo tarball .-> EXT

    classDef fe fill:#E6F7F0,stroke:#0B7A62,color:#0B2E27
    classDef api fill:#DFF1FF,stroke:#2F6FA5,color:#0B2340
    classDef wk fill:#FFF4DE,stroke:#C98A1B,color:#3A2804
    classDef store fill:#103931,stroke:#6CE0B9,color:#E7F5EE
    class SPA,RP fe
    class H api
    class Q,ORC,SY,OS,SC wk
    class DB,AV,WS store
```

### 🔄 Scan pipeline

```mermaid
flowchart TD
    A["Submit GitHub URL, ZIP or SBOM"] --> B{"Valid input?"}
    B -- No --> X["Actionable validation error"]
    B -- Yes --> C["queued<br/>project, scan, source and job<br/>written in one transaction"]
    C --> D["preparing_workspace<br/>isolated UUID dir · safe tarball fetch<br/>or guarded ZIP extraction"]
    D --> E["detecting_ecosystems<br/>manifests, lockfiles, support level"]
    E --> F["generating_sbom<br/>Syft → CycloneDX + SPDX<br/>components, hashes, PURLs, edges"]
    F --> G["analyzing_vulnerabilities<br/>OSV-Scanner + cached OSV.dev enrichment"]
    F --> H["inspecting_licenses<br/>ScanCode file evidence + declared metadata"]
    G --> I["normalizing_results<br/>dependency paths · license policy<br/>risk score · triage carry-forward"]
    H --> I
    I --> J["finalizing_report<br/>JSON · CSV · HTML from DB rows"]
    J --> K{"Every engine finished?"}
    K -- Yes --> L(["completed"])
    K -- No --> M(["completed_with_warnings<br/>partial results kept, coverage flagged"])

    classDef stage fill:#E6F7F0,stroke:#0B7A62,color:#0B2E27
    classDef bad fill:#FDE7E5,stroke:#D9483B,color:#4A0F0A
    classDef ok fill:#103931,stroke:#6CE0B9,color:#E7F5EE
    class C,D,E,F,G,H,I,J stage
    class X,M bad
    class L ok
```

### 📡 What happens when you click **Start scan**

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as React UI
    participant NG as Nginx
    participant API as Go API
    participant PG as PostgreSQL
    participant W as Worker
    participant ENG as Syft · OSV · ScanCode

    User->>UI: Choose repo / ZIP / SBOM
    UI->>NG: POST /api/scans
    NG->>API: proxy
    API->>PG: insert project, scan, source, scan_job (one tx)
    API-->>UI: 201 { scan id }
    UI->>NG: GET /api/scans/{id}/events (SSE)
    loop every poll interval
        W->>PG: claim job (FOR UPDATE SKIP LOCKED)
    end
    W->>ENG: run stages in an isolated workspace
    W->>PG: stage events + heartbeat (extends lease)
    PG-->>API: new events
    API-->>UI: stream stage progress
    W->>PG: commit normalized results atomically
    W->>PG: status = completed / completed_with_warnings
    API-->>UI: final event
    UI->>User: Findings, SBOM, licenses, reports
```

### 🧵 Durable job lifecycle

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running: worker claims with lease
    running --> running: heartbeat extends lease
    running --> queued: lease expired → recovered
    running --> completed
    running --> completed_with_warnings: an engine degraded
    running --> failed
    queued --> cancelled: cancel requested
    running --> cancelled: checked between stages
    completed --> [*]
    completed_with_warnings --> [*]
    failed --> [*]: Retry creates a new scan ID
    cancelled --> [*]: Retry creates a new scan ID
```

<img src="assets/divider.svg" width="100%" alt=""/>

## 🧰 Tech Stack

| Layer | Technology | Role |
| --- | --- | --- |
| **Frontend** | React 18, TypeScript 5, Vite 6 | Single-page app and production build |
| **UI** | Tailwind CSS 3, Radix UI, Lucide, Framer Motion | Components, theming, motion with reduced-motion support |
| **Data & tables** | TanStack Query 5, TanStack Table 8, Zod | Server state, large tables, runtime validation |
| **Visualisation** | Apache ECharts 5, Three.js | Charts, treemaps, Dependency Universe projection |
| **Web server** | Nginx (unprivileged) | Serves the SPA, proxies `/api`, unbuffered SSE |
| **API** | Go 1.24, Chi v5, pgx v5 | REST API, SSE stream, structured JSON logging |
| **Worker** | Go 1.24 | Durable PostgreSQL job queue: leases, heartbeats, retries, stale recovery, cancellation |
| **Database** | PostgreSQL 16 | Scans, findings, SBOM metadata, audit logs, OSV cache, embedded versioned migrations |
| **SBOM engine** | Anchore **Syft 1.58.0** (SHA-256 verified) | Component inventory → CycloneDX JSON & SPDX JSON |
| **Vulnerability engine** | Google **OSV-Scanner v2.8.0** + OSV.dev API | Known-vulnerability matching and advisory enrichment |
| **License engine** | **ScanCode Toolkit 33.0.0** (isolated Python 3.11 venv) | File-level license and copyright evidence |
| **Runtime** | Docker, Docker Compose v2 | Four services, non-root, `no-new-privileges`, `cap_drop: ALL` |
| **Testing** | Go test, Vitest, Testing Library, Playwright, axe-core | Unit, component, end-to-end and accessibility checks |
| **Quality** | ESLint 9, typescript-eslint, Prettier | Linting and formatting |

### 🌐 Supported inputs and ecosystems

| Input | Details |
| --- | --- |
| **Public GitHub repository** | `https://github.com/owner/repository`, fetched as an HTTPS tarball with SSRF IP blocking and a GitHub-only redirect allowlist. No `git` hooks or repo scripts are ever executed. |
| **ZIP archive** | 128 MiB compressed / 200 MiB extracted by default; files above 8 MiB upload in parts. Checked for magic bytes, file count, compression ratio (ZIP-bomb guard), path traversal and symlinks. |
| **Existing SBOM** | CycloneDX JSON or SPDX JSON up to 50 MiB, validated structurally and analysed against OSV. |

| Ecosystem | Manifests | Support |
| --- | --- | --- |
| JavaScript / TypeScript | npm, yarn, pnpm | ✅ |
| Python | pip, Poetry, uv | ✅ (Pipenv partial) |
| Go | `go.mod`, `go.sum` | ✅ |
| Rust | Cargo | ✅ |
| Java | Maven, Gradle | ⚠️ Partial (no build execution) |

Unsupported or partially supported manifests are flagged in the scan rather than counted as full coverage.

<img src="assets/divider.svg" width="100%" alt=""/>

## ⚡ Quick Start

You do **not** need Go, Node.js, PostgreSQL, Syft, OSV-Scanner or ScanCode on your machine. Everything runs inside the Docker images.

### Prerequisites

| Requirement | Notes |
| --- | --- |
| Docker Engine or Docker Desktop | With **Docker Compose v2** (`docker compose`) |
| Git | To clone the repository |
| ~4 GiB free RAM | Compose limits: worker 2 GiB, PostgreSQL 1 GiB, API 512 MiB, frontend 256 MiB |
| Free disk space | Images, scan workspaces, SBOMs and reports |
| Internet access | Image builds, GitHub tarballs and OSV.dev enrichment |

### 1️⃣ Clone

```bash
git clone https://github.com/LoganthP/SupplyShield.git
cd SupplyShield
```

### 2️⃣ Create your `.env`

<table>
<tr><th>Windows PowerShell</th><th>Linux / macOS</th></tr>
<tr>
<td>

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

</td>
<td>

```bash
test -f .env || cp .env.example .env
```

</td>
</tr>
</table>

Then open `.env` and **change `POSTGRES_PASSWORD`** (and the matching password inside `DATABASE_URL`). Set it before the first start: PostgreSQL stores it in its volume.

### 3️⃣ Build and start

```bash
docker compose up --build -d
```

The first build downloads and verifies the scanner binaries and installs ScanCode, so it takes a few minutes.

### 4️⃣ Check that everything is healthy

```bash
docker compose ps
curl http://localhost:8082/api/health
```

On PowerShell use `Invoke-RestMethod http://localhost:8082/api/health`. With `SUPPLYSHIELD_PASSWORD` set, add `-u operator:<password>` to `curl`.

### 5️⃣ Open the app

➡️ **http://localhost:8082** → **New Scan**.

### 🧷 Try it with the bundled test fixture

`examples/sample-vulnerable-project/` contains pinned older manifests (`package.json`, `package-lock.json`, `requirements.txt`, `LICENSE`) so you can verify vulnerability, SBOM and license detection end to end. Nothing is seeded into the database automatically.

<table>
<tr><th>Windows PowerShell</th><th>Linux / macOS</th></tr>
<tr>
<td>

```powershell
Compress-Archive -Path examples\sample-vulnerable-project\* `
  -DestinationPath sample.zip -Force
```

</td>
<td>

```bash
cd examples/sample-vulnerable-project
zip -r ../../sample.zip . && cd ../..
```

</td>
</tr>
</table>

Upload `sample.zip` through **New Scan → ZIP Archive** and follow the live pipeline.

### 🧰 Everyday commands

| Action | Command |
| --- | --- |
| Follow all logs | `docker compose logs -f --tail=200` |
| Follow the worker only | `docker compose logs -f worker` |
| Follow API + worker | `docker compose logs -f api worker` |
| Restart after changing `.env` | `docker compose up -d` |
| Rebuild after pulling changes | `docker compose up --build -d` |
| Stop (keep all data) | `docker compose down` |
| Stop **and delete all scan data** | `docker compose down -v` ⚠️ |

> [!WARNING]
> `docker compose down -v` permanently deletes the `postgres_data`, `artifact_data` and `workspace_data` volumes, including every historical scan. Back them up first.

<img src="assets/divider.svg" width="100%" alt=""/>

## 🧭 Using SupplyShield

**Scan a repository or ZIP**

1. Click **New Scan** and choose **GitHub repository** or **ZIP archive**.
2. Validate the source and start the scan.
3. Watch the stages and execution events stream in. Cancel at any time.
4. Review **Vulnerabilities**, **Dependency Universe** and **Licenses**, then triage findings.
5. Inspect or download the SBOM in **SBOM Studio** and the HTML / JSON / CSV reports in **Reports**.
6. Rescan later from the scan or project page. **Security Journey** compares any two completed scans.

**Import an SBOM:** choose **SBOM** in **New Scan**, upload a CycloneDX or SPDX JSON file, and SupplyShield analyses the inventory against OSV. License inspection is skipped with an explicit note because there are no source files.

**Navigate fast:** `Ctrl+K` / `⌘+K` opens the command palette. In the Universe, drag to rotate, `Shift`-drag to pan, scroll to zoom, `Enter` focuses the first search hit and `Esc` clears the selection.

<img src="assets/divider.svg" width="100%" alt=""/>

## 📊 Understanding results

| Measure | What it counts |
| --- | --- |
| **Raw scanner matches** | Matches emitted by OSV-Scanner before deduplication |
| **Unique advisories** | Distinct primary advisories (aliases are kept, not merged by inference) |
| **Findings** | Advisory + ecosystem + package + installed version occurrences |
| **Components** | Syft inventory plus OSV package keys missing from it |
| **Direct / transitive / unclassified** | From SBOM root links, npm manifests and lockfiles, and exact Python requirements; missing evidence stays *unclassified* |

<details>
<summary><b>⚖️ How the risk score is calculated</b></summary>

<br/>

The score is an application-defined prioritisation aid, not an industry standard. Weights live in **Settings** and the stored policy governs each new scan.

```mermaid
flowchart LR
    V["Each active finding<br/>critical 20 · high 10 · medium 4<br/>low 1 · unknown 1"] --> M1["× 1.25 if direct"]
    M1 --> M2["× 1.15 if no fix recorded"]
    L["License records<br/>denied 12 · restricted 6 · unknown 1"]
    MD["Missing license, PURL or version<br/>0.5 per component, max 15"]
    M2 --> S(("Sum"))
    L --> S
    MD --> S
    S --> C["Cap at 100"]
    C --> G["Grade<br/>A 0 · B 20 · C 40 · D 60 · F 80"]
```

- Findings triaged as **resolved** or **false positive** are excluded; a resolved finding that reappears on rescan is reopened.
- **Uninspected** license records do not add the unknown-license penalty.
- Scans without vulnerability coverage or an inventory are **unrated** rather than scored as clean.

</details>

<details>
<summary><b>🧾 License states</b></summary>

<br/>

| State | Meaning |
| --- | --- |
| Allowed / Review / Restricted / Denied | Your configured policy applied to detected or declared evidence |
| Unknown | No conclusive policy classification. **Never treated as permissive.** |
| Uninspected | ScanCode did not inspect it (SBOM import, timeout, size limit) |

License policy classifications are configurable review rules and **do not constitute legal advice**.

</details>

<img src="assets/divider.svg" width="100%" alt=""/>

## ⚙️ Configuration

All settings live in `.env` (copied from [`.env.example`](.env.example)). Run `docker compose up -d` after changing them.

| Group | Variable | Default | Purpose |
| --- | --- | --- | --- |
| **App** | `APP_PORT` | `8082` | Host port for the UI and `/api` |
| | `APP_BIND_ADDRESS` | `127.0.0.1` | Host interface to bind (loopback only) |
| | `APP_ENV` / `LOG_LEVEL` | `production` / `info` | Runtime mode and log verbosity |
| **Access** | `SUPPLYSHIELD_PASSWORD` | *(empty)* | Enables API Basic auth for user `operator` |
| | `CORS_ALLOWED_ORIGINS` | `http://localhost:8082,…` | Must match `APP_PORT` if you change it |
| | `RATE_LIMIT_REQUESTS_PER_MINUTE` | `180` | Per-IP token bucket |
| **Database** | `POSTGRES_DB` / `POSTGRES_USER` | `supplyshield` | Database name and user |
| | `POSTGRES_PASSWORD` | `change-me-…` | **Change before first start** |
| **Uploads** | `MAX_ZIP_UPLOAD_SIZE_MB` | `128` | Compressed ZIP limit |
| | `MAX_UPLOAD_SIZE_MB` | `50` | SBOM upload limit |
| | `MAX_EXTRACTED_SIZE_MB` / `MAX_ARCHIVE_FILES` | `200` / `10000` | Extraction caps |
| | `MAX_COMPRESSION_RATIO` | `100` | ZIP-bomb guard |
| **Worker** | `WORKER_CONCURRENCY` | `1` | Parallel scans |
| | `SCAN_TIMEOUT_SECONDS` | `900` | Whole-scan deadline |
| | `SYFT_` / `OSV_` / `SCANCODE_TIMEOUT_SECONDS` | `120` / `180` / `180` | Per-stage deadlines |
| | `SCANCODE_PROCESSES` / `SCANCODE_MAX_FILE_KB` | `2` / `2048` | License scan parallelism and file size cap |
| | `MAX_SCAN_RETRIES` / `WORKER_LEASE_SECONDS` | `2` / `120` | Retry and lease behaviour |
| **Intelligence** | `OSV_API_BASE_URL` / `OSV_CACHE_TTL_HOURS` | `https://api.osv.dev` / `24` | Advisory enrichment and cache |
| | `GITHUB_TOKEN` | *(empty)* | Optional read-only token for higher GitHub rate limits; never logged or stored |

<img src="assets/divider.svg" width="100%" alt=""/>

## 🔌 REST API

Everything is served under `/api` through Nginx. Machine-readable metadata: `GET /api/openapi.json`. Full list: [docs/api.md](docs/api.md).

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | API, database, queue depth and latest worker heartbeat |
| `POST` | `/api/scans` | Create and enqueue a scan (JSON for GitHub, multipart for ZIP / SBOM) |
| `GET` | `/api/scans/{id}` | Summary, warnings, risk breakdown, scanner versions |
| `GET` | `/api/scans/{id}/events` | Live SSE stream, or JSON with `?stream=false` |
| `GET` | `/api/scans/{id}/vulnerabilities` | Filtered, paginated findings |
| `GET` | `/api/scans/{id}/sbom/download?format=cyclonedx-json\|spdx-json` | Download the SBOM |
| `GET` | `/api/scans/{id}/reports/{json\|csv\|html}` | Download a report |
| `GET` | `/api/projects/{id}/compare?base={id}&target={id}` | Introduced / resolved findings and dependency drift |
| `PATCH` | `/api/findings/{id}/triage` | Record a triage decision |
| `GET` / `PUT` | `/api/policies` | Read or update license and risk policy |

```bash
# Queue a scan of a public repository
curl -X POST http://localhost:8082/api/scans \
  -H "Content-Type: application/json" \
  -d '{"source_type":"github","repository_url":"https://github.com/owner/repository"}'

# Follow its events without SSE
curl "http://localhost:8082/api/scans/<scan-id>/events?stream=false"
```

> [!TIP]
> Check the exact request fields in `GET /api/openapi.json` for your build before scripting against the API.

<img src="assets/divider.svg" width="100%" alt=""/>

## 🔐 Security model

- **Isolated, unprivileged containers:** API and worker run as UID 10001 with `no-new-privileges` and `cap_drop: ALL`. The Docker socket is never mounted.
- **Loopback by default:** only the frontend publishes a port, bound to `127.0.0.1`. PostgreSQL is never exposed.
- **SSRF protection:** GitHub URLs must be HTTPS on `github.com` with no credentials, ports, queries or fragments. Resolved IPs in loopback, RFC 1918, link-local, CGNAT and cloud-metadata ranges are blocked.
- **Safe archives:** magic-byte checks, size and file-count caps, compression-ratio limit, path-traversal guard and symlink rejection.
- **No code execution:** repository scripts, hooks and builds are never run.
- **Clean workspaces:** each scan gets its own UUID directory, removed after success, failure or cancellation.
- **Secrets stay out of logs:** structured logs redact `password`, `token`, `secret`, `authorization` and `database_url`.
- **API hardening:** per-IP rate limiting, strict security headers, configurable CORS and optional Basic auth.

There is one shared operator identity, with no per-user roles or tenant isolation. Treat uploads, SBOMs, reports and backups as sensitive data. An obscure or public development URL is **not** authentication. Details: [docs/security.md](docs/security.md).

<img src="assets/divider.svg" width="100%" alt=""/>

## 🧑‍💻 Development & testing

**Frontend** (from `frontend/`):

```bash
npm ci
npm run dev          # Vite on http://localhost:5173, proxies /api to http://127.0.0.1:8082
npm run lint
npm run typecheck
npm test             # Vitest
npm run build        # production build to dist/
```

Run the Docker stack alongside `npm run dev` so the proxy has an API to talk to, or point it elsewhere with `SUPPLYSHIELD_API=http://host:port`.

**Backend** (Go 1.24, from `backend/`):

```bash
go test ./...
go vet ./...
```

No local Go? Use the official image:

```bash
docker run --rm -v "$PWD/backend":/src -w /src golang:1.24-bookworm sh -c "go test ./... && go vet ./..."
```

**End-to-end and accessibility** (Playwright, against an *isolated* copy on port 18082, never your real data):

```bash
cd frontend
npx playwright install chromium
SS_URL=http://127.0.0.1:18082 SS_WRITE_TESTS=isolated npm run e2e
SS_URL=http://127.0.0.1:18082 node e2e/survey.mjs   # screenshots + axe WCAG 2 A/AA
```

The browser suite expects a populated copy with two completed scans of one project. Write tests create and archive projects and change policy, so never point them at your main install.

### 📁 Project structure

```text
SupplyShield/
├── backend/
│   ├── cmd/
│   │   ├── api/              # REST API entry point
│   │   └── worker/           # background scan worker entry point
│   ├── internal/
│   │   ├── api/              # router, handlers, middleware, chunked uploads
│   │   ├── scanner/          # orchestrator, source intake, ecosystems, evidence
│   │   │   ├── syft/         # Anchore Syft client
│   │   │   ├── osv/          # OSV-Scanner + OSV.dev client
│   │   │   └── scancode/     # ScanCode client and file filters
│   │   ├── jobs/             # durable PostgreSQL job queue
│   │   ├── risk/             # explainable risk engine
│   │   ├── policies/         # license policy engine
│   │   ├── reports/          # JSON, CSV and HTML report generator
│   │   ├── storage/          # artifact storage
│   │   ├── database/  config/  logging/  models/
│   ├── migrations/           # embedded, versioned SQL (001–005)
│   └── tests/
├── frontend/
│   ├── src/
│   │   ├── features/         # dashboard, scanner, vulnerabilities, dependencies,
│   │   │                     # licenses, sbom, reports, projects, settings, journey…
│   │   ├── components/       # layout, ui primitives, charts
│   │   └── api/  hooks/  lib/  types/  test/
│   ├── e2e/                  # Playwright specs and axe survey
│   └── nginx.conf
├── docker/                   # Dockerfile.api · Dockerfile.worker · Dockerfile.frontend
├── docs/                     # architecture, API, security, troubleshooting, screenshots
├── examples/sample-vulnerable-project/
├── docker-compose.yml
└── .env.example
```

<img src="assets/divider.svg" width="100%" alt=""/>

## 🛠️ Troubleshooting

<details>
<summary><b>The app doesn't open on port 8082</b></summary>

```bash
docker compose ps
docker compose logs --tail=200
docker compose config
```

If the port is taken, set `APP_PORT=8090` (for example) in `.env`, update `CORS_ALLOWED_ORIGINS` to match, and run `docker compose up -d`.
</details>

<details>
<summary><b>Database credentials don't match</b></summary>

PostgreSQL keeps the password from the **first** start inside `postgres_data`. Restore the original `POSTGRES_PASSWORD`, or reset with `docker compose down -v` (⚠️ deletes all scan data) and start again.
</details>

<details>
<summary><b>A scan sits on one stage</b></summary>

```bash
docker compose logs -f --tail=300 worker
```

Check worker heartbeats, CPU, memory, disk space and the stage timeouts in `.env`. A stage label alone does not prove a scanner is still active.
</details>

<details>
<summary><b>Large scans time out during license inspection</b></summary>

ScanCode reads license text across many files. Compose allows 900 s per scan and one scan at a time under a 2 GiB worker limit. Older `.env` files may still say 300 s: set `SCAN_TIMEOUT_SECONDS=900` and `WORKER_CONCURRENCY=1`, then `docker compose up -d worker` while the queue is idle. Valid SBOM and vulnerability results are kept, and **Retry License Stage** resumes with cached results.
</details>

<details>
<summary><b>OSV.dev or GitHub is unreachable</b></summary>

The `worker` needs outbound HTTPS to `api.osv.dev`, `api.github.com` and `codeload.github.com`. Behind a corporate proxy, pass `HTTPS_PROXY` / `HTTP_PROXY` to the worker service. Scans then finish as `completed_with_warnings` with whatever the offline engines produced.
</details>

<details>
<summary><b>ZIP upload returns HTTP 413</b></summary>

Refresh the scan page to load the current uploader and check `GET /api/uploads/limits`. Any proxy in front of SupplyShield must accept at least 8 MiB per request.
</details>

<details>
<summary><b>Scan history disappears after a restart</b></summary>

You probably ran `docker compose down -v`. Use `docker compose down` to keep volumes, and back up `postgres_data` and `artifact_data` together.
</details>

More in [docs/troubleshooting.md](docs/troubleshooting.md).

<img src="assets/divider.svg" width="100%" alt=""/>

## 🗺️ Roadmap

Not yet implemented:

- [ ] Per-user authentication and organisation roles
- [ ] Continuous monitoring and scheduled rescans
- [ ] CI/CD security gates
- [ ] Container image scanning
- [ ] Package provenance and attestation verification
- [ ] Full VEX workflows
- [ ] External exploit feeds (CISA KEV, EPSS)
- [ ] Full CycloneDX / SPDX schema validation (today it is structural)
- [ ] Server-side PDF reports (today: browser print)
- [ ] Automated retention and purge policies

## 📚 Documentation

| Document | What's inside |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Services, pipeline stages and the durable job queue |
| [docs/api.md](docs/api.md) | Every REST endpoint, plus chunked ZIP uploads |
| [docs/security.md](docs/security.md) | Security and privacy model, network egress |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Common problems and fixes |
| [docs/observatory.md](docs/observatory.md) | Release notes, verification run, scoring details, upgrade steps |

**Engines and standards:** [OSV.dev](https://osv.dev/) · [OSV-Scanner](https://github.com/google/osv-scanner) · [Anchore Syft](https://github.com/anchore/syft) · [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) · [CycloneDX](https://cyclonedx.org/specification/overview/) · [SPDX](https://spdx.dev/specifications/) · [OWASP SCVS](https://owasp.org/www-project-software-component-verification-standard/)

## 🤝 Contributing

Issues and pull requests are welcome.

1. Fork the repo and create a branch.
2. Run the [frontend and backend checks](#-development--testing) before opening a pull request.
3. When reporting a bug, include the commit, OS, Docker version, scan ID, redacted logs, steps to reproduce, and expected vs actual behaviour.

> [!CAUTION]
> Never attach secrets, access tokens, private source code or unredacted scan artifacts to a public issue.

## ⚖️ Disclaimer

License policy results are configurable review rules, **not legal advice**. Scan results reflect the input and the scanners' coverage at scan time. SupplyShield bundles third-party engines (OSV-Scanner, Syft, ScanCode Toolkit) that keep their own licenses.

<div align="center">

<img src="assets/divider.svg" width="100%" alt=""/>

<img src="assets/logo.svg" width="56" alt="SupplyShield logo"/>

**SupplyShield** · Know every dependency. Secure every release.

Made by [Loganth P](https://github.com/LoganthP)

<a href="https://github.com/LoganthP"><img src="https://img.shields.io/badge/GitHub-LoganthP-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"/></a>
<a href="https://www.linkedin.com/in/loganth-p-158667280/"><img src="https://img.shields.io/badge/LinkedIn-Loganth_P-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"/></a>

<sub>If SupplyShield helped you understand your dependencies, a ⭐ on the repo is much appreciated.</sub>

</div>
