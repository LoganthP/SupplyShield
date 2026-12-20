# SupplyShield — Render Deployment Guide

This guide walks you through deploying SupplyShield on **Render** using the **free-tier demonstration blueprint** (`render.yaml`) and shows how to upgrade to the **full multi-engine production blueprint** (`render.full.yaml`).

---

## Architecture Comparison

| Capability | Free-Tier Demo (`render.yaml`) | Full Production (`render.full.yaml`) |
|---|---|---|
| Frontend | Render Static Site (`frontend/dist`) | Render Static Site (`frontend/dist`) |
| API Server | Render Web Service (`go`, `plan: free`) | Render Web Service (`docker`, `plan: starter`) |
| Background Worker | Embedded sequential runner (`EMBEDDED_WORKER=true`, concurrency `1`) | Dedicated Render Background Worker (`docker/Dockerfile.worker`, `plan: standard`) |
| Dependency & SBOM | Pure-Go manifest/lockfile parser (`package-lock.json`, `package.json`, `requirements.txt`, `go.mod`, `Cargo.lock`, `poetry.lock`) → CycloneDX 1.6 | Anchore Syft v1.58.0 → CycloneDX & SPDX |
| Vulnerability Intel | Live **OSV.dev API** (`/v1/querybatch` + `/v1/vulns/{id}`) | OSV-Scanner v2.8.0 + OSV.dev enrichment |
| License Detection | Declared manifest licenses only (unknown left unclassified) | ScanCode Toolkit 33.0.0 (filtered, batched, SHA-256 cached) |
| Database | External managed PostgreSQL (`DATABASE_URL` with `sslmode=require`) | Render PostgreSQL 16 (or external managed Postgres) |
| Artifact Storage | Private **Cloudflare R2** bucket (`STORAGE_BACKEND=r2`) | Private **Cloudflare R2** bucket (`STORAGE_BACKEND=r2`) |

> **Honest Free-Tier Limitations:** Render Free web services spin down after inactivity, have 512 MB RAM, do not include persistent disks, and do not provide free background workers. In `SCAN_MODE=lite`, SupplyShield never fabricates scanner results — Syft, OSV-Scanner CLI, and ScanCode Toolkit are explicitly reported as unavailable/skipped in scan warnings and `scanner_versions`.

---

## Step 1 — Provision PostgreSQL

1. Create a managed PostgreSQL 16 database (Render Postgres, Neon, or Supabase).
2. Copy its connection string and ensure SSL is enabled:
   ```text
   postgres://<user>:<password>@<host>:5432/<database>?sslmode=require
   ```
3. You do **not** need to run SQL migrations manually — SupplyShield runs embedded idempotent migrations (`001`–`005`) automatically on startup.

---

## Step 2 — Create a Private Cloudflare R2 Bucket

See [STORAGE.md](./STORAGE.md) for full details. Quick summary:
1. Open **Cloudflare Dashboard → R2 → Create bucket**.
2. Name it `supplyshield-artifacts` and keep **Public Access OFF** (private).
3. Go to **R2 → Manage R2 API Tokens → Create API token** with **Object Read & Write** scoped to `supplyshield-artifacts`.
4. Save these values securely:
   - `R2_ACCOUNT_ID`
   - `R2_ACCESS_KEY_ID`
   - `R2_SECRET_ACCESS_KEY`
   - `R2_BUCKET` = `supplyshield-artifacts`
   - `R2_ENDPOINT` = `https://<R2_ACCOUNT_ID>.r2.cloudflarestorage.com`

---

## Step 3 — Connect GitHub to Render

1. Sign in to [dashboard.render.com](https://dashboard.render.com/).
2. Connect your GitHub account and grant access to `LoganthP/SupplyShield`.
3. Select **New → Blueprint** and pick `LoganthP/SupplyShield` (branch: `main`).
4. Render loads `render.yaml` (free-tier demo — **no paid worker**).

---

## Step 4 — Exact Render Service Settings (if configuring manually)

### Backend — Web Service (`supplyshield-api`)
| Field | Value |
|---|---|
| Runtime | `Go` |
| Branch | `main` |
| Root Directory | `backend` |
| Build Command | `go build -tags netgo -ldflags '-s -w' -o app ./cmd/api` |
| Start Command | `./app` |
| Plan | `Free` |
| Health Check Path | `/healthz` |

### Frontend — Static Site (`supplyshield-web`)
| Field | Value |
|---|---|
| Branch | `main` |
| Root Directory | `frontend` |
| Build Command | `npm ci --no-audit --no-fund && npm run build` |
| Publish Directory | `dist` |
| Rewrite Rule | Source: `/*` → Destination: `/index.html` (`Rewrite`) |

---

## Step 5 — Configure Environment Variables & CORS

In **`supplyshield-api`** → **Environment**, fill in the prompted secrets:
- `DATABASE_URL` — your managed Postgres URL (`?sslmode=require`)
- `R2_ACCOUNT_ID`
- `R2_ACCESS_KEY_ID`
- `R2_SECRET_ACCESS_KEY`
- `R2_BUCKET`
- `R2_ENDPOINT`
- `CORS_ALLOWED_ORIGINS` — **exact** frontend URL with no trailing slash, e.g.:
  `https://supplyshield-web.onrender.com`
- Optional: `GITHUB_TOKEN` (read-only PAT for higher GitHub API limits)
- Optional: `SUPPLYSHIELD_PASSWORD` (enables HTTP Basic Auth for username `operator`)

In **`supplyshield-web`** → **Environment**:
- `VITE_API_BASE_URL` = `https://supplyshield-api.onrender.com/api`

> Trigger a **Manual Deploy → Clear build cache & deploy** on `supplyshield-web` after setting `VITE_API_BASE_URL` because Vite embeds `VITE_*` variables at build time.

---

## Step 6 — Verify the Live Deployment

1. Check API liveness: `GET https://<api>.onrender.com/healthz` → `200 OK`, `"status": "ok"`.
2. Check readiness (DB + R2): `GET https://<api>.onrender.com/readyz` → `200 OK`, `"database": true, "storage": true, "storage_backend": "r2"`.
3. Open `https://<web>.onrender.com`, navigate to `/overview` and `/scan`.
4. Submit a small ZIP or public GitHub repository containing `package-lock.json`, `requirements.txt`, or `go.mod`.
5. Confirm:
   - Scan transitions through live SSE events (`queued` → `preparing_workspace` → `analyzing_vulnerabilities` → `completed_with_warnings`).
   - Real OSV.dev vulnerabilities and a CycloneDX 1.6 SBOM are stored and downloadable.
   - Data persists across a manual restart of `supplyshield-api`.

---

## Step 7 — Inspect Logs

- **Build logs:** Render Dashboard → Service → **Events / Deploy** log.
- **Runtime logs:** Render Dashboard → Service → **Logs** (structured JSON via Go `slog`; credentials are never logged).

---

## Step 8 — Upgrading to Full Multi-Engine Production Scanning

When you need **Anchore Syft**, **OSV-Scanner CLI**, and **ScanCode Toolkit**:
1. Deploy using `render.full.yaml` (or switch `supplyshield-api` to `docker/Dockerfile.api` with `SCAN_MODE=full` and `EMBEDDED_WORKER=false`, then add the `supplyshield-worker` Docker background worker using `docker/Dockerfile.worker`).
2. Keep the same `DATABASE_URL` and Cloudflare R2 bucket — existing scan history and artifacts remain fully compatible.
