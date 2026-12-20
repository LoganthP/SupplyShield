# SupplyShield

**Security Observatory**

[Release notes, verification and upgrade instructions](docs/observatory.md) · [Overview](docs/screenshots/overview.png) · [Dependency Universe](docs/screenshots/dependencies.png) · [Security Journey](docs/screenshots/journey.png) · [Executive Intelligence](docs/screenshots/intelligence.png)

Use Ctrl+K or Command+K to navigate. Security Journey includes archived projects. A retry creates a new scan ID. The first completed snapshot remains the baseline.

**Access** — The default installation is for private loopback use. Before exposing it through any tunnel, configure an access gateway and TLS. Set `SUPPLYSHIELD_PASSWORD` to enable API Basic authentication for the user `operator`.

SupplyShield is a real-world **Software Composition Analysis (SCA)** and **Software Supply Chain Security** platform. It orchestrates genuine, pinned open-source scanning engines — **Google OSV-Scanner**, **Anchore Syft**, and **ScanCode Toolkit** — backed by **PostgreSQL**, a **Go REST API + durable background worker**, and a polished **React + TypeScript + Tailwind + Apache ECharts** interface.

Every finding, SBOM component, dependency edge, license detection, and dashboard metric comes directly from actual repository contents, scanner outputs, and persisted PostgreSQL records. No fake statistics, no fabricated CVEs, no simulated scans.

---

## Quick Start (Docker Compose — Recommended)

You do **not** need Go, Node.js, PostgreSQL, Syft, OSV-Scanner, or ScanCode installed on your host machine. All runtime dependencies are bundled inside the Docker images.

### Windows PowerShell

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up --build -d
```

### Linux / macOS

```bash
test -f .env || cp .env.example .env
docker compose up --build -d
```

Open **http://localhost:8082** in your browser.

### Common Operations

| Action | Command |
| --- | --- |
| View live logs | `docker compose logs -f` |
| View worker logs only | `docker compose logs -f worker` |
| Stop services (keep data) | `docker compose down` |
| Stop services **and delete all scan data** | `docker compose down -v` *(Warning: permanently deletes PostgreSQL and artifact volumes!)* |

> **Configurable port:** Set `APP_PORT` in `.env` (default: `8082`). By default the app binds to `127.0.0.1` (`APP_BIND_ADDRESS`).

---

## Architecture & Pinned Engines

| Component | Version / Technology |
| --- | --- |
| Frontend | React 18, Vite 6, TypeScript, Tailwind CSS, TanStack Query & Table, Apache ECharts, Three.js, Framer Motion, Nginx unprivileged |
| API Server | Go 1.24, Chi v5, pgx v5, structured JSON logging, SSE live scan stream |
| Background Worker | Go 1.24 durable PostgreSQL job queue (leases, heartbeats, retries, stale recovery, cancellation) |
| Database | PostgreSQL 16 (embedded versioned migrations) |
| Vulnerability Engine | Google **OSV-Scanner `v2.8.0`** + **OSV.dev API** enrichment (cached in Postgres) |
| SBOM Engine | Anchore **Syft `v1.58.0`** (SHA-256 verified binary) → CycloneDX JSON & SPDX JSON |
| License Engine | **ScanCode Toolkit `33.0.0`** (isolated Python 3.11 venv) |

---

## Supported Inputs & Ecosystems

- **Public GitHub repositories** (`https://github.com/owner/repository`) — downloaded via HTTPS tarball API with SSRF IP-blocking and redirect host allowlists; no `git` hooks or repository scripts are ever executed.
- **ZIP archive uploads** (128 MiB by default, sent in 8 MiB parts for large files, 200 MiB extracted) — validated by magic bytes, size limit, extracted byte/file count caps, compression ratio check (ZIP bomb protection), path-traversal guard, and symlink rejection.
- **Existing SBOM uploads** (50 MiB by default) — CycloneDX JSON and SPDX JSON validated and analyzed against OSV.

**Ecosystem detection:**
- JavaScript / TypeScript (`npm`, `yarn`, `pnpm`)
- Python (`pip`, `Poetry`, `uv`, `Pipenv` partial)
- Go (`go.mod`, `go.sum`)
- Java (`Maven`, `Gradle` partial without build execution)
- Rust (`Cargo`)

Unsupported or partially supported manifests are clearly flagged rather than falsely claiming complete coverage.

---

## Controlled Test Fixture

A clearly labelled test fixture lives in `examples/sample-vulnerable-project/` containing pinned older open-source manifests (`package.json`, `package-lock.json`, `requirements.txt`, `LICENSE`). Zip it and upload it via **New Scan → ZIP Archive** to verify real end-to-end vulnerability, SBOM, and license detection. **Nothing is automatically seeded into the database.**

---

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Security & Privacy Model](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)

## Important Disclaimer

License policy classifications are configurable organizational review rules and **do not constitute legal advice**.
