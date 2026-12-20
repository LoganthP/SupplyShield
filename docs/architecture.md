# SupplyShield Architecture

```
Browser (http://localhost:8082)
   │
   ▼
frontend (Nginx unprivileged, port 8080)
   ├── /          → React SPA (static production build)
   ├── /api/*     → Reverse proxy to api:8080
   └── /api/scans/{id}/events → Unbuffered SSE stream
          │
          ▼
api (Go 1.24 + Chi, non-root UID 10001) ◄──┐
   │                                       │ shared volume: artifact_data
   ▼                                       │
postgres (PostgreSQL 16) ◄─────────────────┴── worker (Go 1.24, non-root UID 10001)
   │  Durable scan_jobs queue                     ├── OSV-Scanner v2.8.0 + OSV.dev API
   │  Versioned migrations (001_init.sql)         ├── Anchore Syft v1.58.0
   │  Normalized findings, SBOM meta, audit logs  └── ScanCode Toolkit 33.0.0
```

## Scan Execution Pipeline

1. **Queued**: API persists `projects`, `scans`, `scan_sources`, and `scan_jobs` in a single transaction.
2. **Preparing Workspace**: Worker allocates an isolated UUID directory under `/var/lib/supplyshield/workspaces` (always cleaned up via `defer`). Safely fetches GitHub tarball or extracts ZIP or stages validated SBOM.
3. **Detecting Ecosystems**: Walks workspace (skipping `.git`, `node_modules`, `.venv`, etc.) to identify manifests, lockfiles, and support levels.
4. **Generating SBOM**: Runs Anchore Syft to produce CycloneDX JSON and SPDX JSON. Parses components, hashes, PURLs, licenses, and real dependency edges.
5. **Analyzing Vulnerabilities**: Runs OSV-Scanner v2 (handling exit codes `0`, `1`, and `128`). Best-effort enriches advisories via `api.osv.dev/v1/vulns/{id}` cached in PostgreSQL `osv_cache`.
6. **Inspecting Licenses**: Runs ScanCode Toolkit on workspace source files (skipped with explicit note for SBOM-only imports). Combines with declared SBOM/package metadata.
7. **Normalizing Results**: Merges packages, reconstructs actual dependency paths, evaluates configurable license policy (unknown licenses are never permissive), computes explainable versioned risk score, carries forward project triage decisions by fingerprint, and commits atomically.
8. **Finalizing Report**: Generates downloadable JSON, CSV, and self-contained HTML reports strictly from persisted database rows. Marks scan `completed` or `completed_with_warnings` if any engine degraded.

## Durable Background Jobs

- Claimed atomically with `FOR UPDATE SKIP LOCKED`.
- Periodic worker heartbeat extends `lease_expires_at`.
- Stale running jobs whose lease expired are automatically recovered on claim or startup.
- Cancellation is checked between stages and propagates context cancellation to subprocesses.
