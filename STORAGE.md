# SupplyShield — Artifact Storage & Cloudflare R2 Setup

SupplyShield uses a pluggable storage abstraction (`backend/internal/storage/`) supporting:
- **`STORAGE_BACKEND=local`** — Local filesystem (default for local development and Docker Compose).
- **`STORAGE_BACKEND=r2`** — **Cloudflare R2** S3-compatible private object storage (required for stateless Render deployments with no persistent disk).

## Why Pure-Go SigV4?
`backend/internal/storage/r2.go` implements AWS Signature V4 (`AWS4-HMAC-SHA256`) using Go's standard library only — zero external cloud SDK dependencies, fast builds (`go build -tags netgo`), and minimal memory footprint on Render Free.

## Stored Artifacts & Key Layout
All object keys are validated against path traversal and scoped under UUIDs:
- `uploads/<scan-id>/archive.zip` — Uploaded source archive
- `uploads/<scan-id>/input-sbom.json` — Imported SBOM
- `scans/<scan-id>/sbom.cdx.json` — Generated CycloneDX SBOM
- `scans/<scan-id>/sbom.spdx.json` — Generated SPDX SBOM (full mode)
- `scans/<scan-id>/osv-matches.json` — Pre-deduplication OSV evidence
- `scans/<scan-id>/report.{json,csv,html}` — Generated scan reports

Content-Type uploads are strictly allowlisted (`application/zip`, `application/json`, `text/csv`, `text/html`, `text/plain`, `application/octet-stream`).

## Setting Up Cloudflare R2
1. Go to **Cloudflare Dashboard → R2 Object Storage**.
2. Click **Create bucket** → name it `supplyshield-artifacts` → keep **Public Access disabled** (private).
3. Go to **R2 → Manage R2 API Tokens → Create API token**:
   - Permissions: **Object Read & Write**
   - Bucket scope: Apply to specific bucket `supplyshield-artifacts` only.
4. Set these environment variables on **`supplyshield-api`** (and **`supplyshield-worker`** in full mode):
   ```env
   STORAGE_BACKEND=r2
   R2_ACCOUNT_ID=<your-cloudflare-account-id>
   R2_ACCESS_KEY_ID=<your-r2-access-key-id>
   R2_SECRET_ACCESS_KEY=<your-r2-secret-access-key>
   R2_BUCKET=supplyshield-artifacts
   R2_ENDPOINT=https://<your-cloudflare-account-id>.r2.cloudflarestorage.com
   R2_PREFIX=prod            # optional key namespace
   R2_PUBLIC_BASE_URL=       # optional; leave empty for private access
   ```
5. **Never** add any `R2_*` variable to the frontend Static Site.

## Downloads, Retries & Cleanup
- Artifacts are streamed/served through authenticated SupplyShield API endpoints (private bucket access). `Store.PresignGet(key, ttl)` is available for time-limited SigV4 presigned GET URLs when needed.
- `PutObject` and `GetObject` automatically retry transient `5xx`/`429`/network errors (up to 3 attempts with backoff) and enforce HTTP timeouts.
- Temporary scan workspaces (`SCAN_WORKSPACE_ROOT`) are always local ephemeral directories removed via `defer store.CleanupWorkspace(...)` plus startup cleanup of workspaces older than 2 hours.
- Configure an **R2 Lifecycle Rule** on `uploads/` (e.g., delete raw ZIP uploads after 30 days) to control storage usage while keeping SBOMs and reports intact.
