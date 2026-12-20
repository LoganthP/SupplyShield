# SupplyShield — Deployment Troubleshooting

## 1. Frontend Loads, but API Requests Return `404` or Hit the Static Site
- **Cause:** `VITE_API_BASE_URL` was missing or set *after* the static site build.
- **Fix:** Set `VITE_API_BASE_URL=https://<api-service>.onrender.com/api` on `supplyshield-web` and trigger **Manual Deploy → Clear build cache & deploy**.

## 2. Browser Shows CORS Error or `403 Cross-origin changes are disabled`
- **Cause:** `CORS_ALLOWED_ORIGINS` on `supplyshield-api` does not exactly match the frontend origin (check `https://`, subdomain, and no trailing slash).
- **Fix:** Set `CORS_ALLOWED_ORIGINS=https://supplyshield-web.onrender.com` (comma-separated for multiple origins; wildcards `*` are rejected in `APP_ENV=production`). Note that `X-Upload-ID` is already permitted for chunked ZIP uploads.

## 3. API Fails to Start with `DATABASE_URL is required` or Connection Refused
- **Cause:** Missing `DATABASE_URL` or missing `?sslmode=require` on external managed Postgres.
- **Fix:** Copy the external Postgres URI, append `?sslmode=require`, and inspect startup logs (`connected to PostgreSQL database host=... sslmode=...` — passwords are never logged).

## 4. API Fails to Start with `R2_* is required when STORAGE_BACKEND=r2`
- **Cause:** One of `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET`, or `R2_ENDPOINT`/`R2_ACCOUNT_ID` is unset.
- **Fix:** Verify all required R2 variables in Render Environment settings, or temporarily use `STORAGE_BACKEND=local` only for ephemeral local testing (never for durable production).

## 5. `/readyz` Returns `503` with `"storage": false`
- **Cause:** Invalid R2 credentials, wrong bucket name, wrong endpoint URL, or token missing read/write permissions for the bucket.
- **Fix:** Confirm `R2_ENDPOINT` matches `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` (no trailing bucket name in endpoint) and the token has **Object Read & Write** on `R2_BUCKET`.

## 6. Scans Stay `queued` Forever
- **Cause:** In `render.yaml` (free tier), `EMBEDDED_WORKER` was accidentally set to `false`; or in `render.full.yaml`, `supplyshield-worker` is stopped/crashed.
- **Fix:** Free tier must set `SCAN_MODE=lite` and `EMBEDDED_WORKER=true`. Full mode requires `supplyshield-worker` running and connected to the same `DATABASE_URL` and R2 bucket.

## 7. Free-Tier Scan Shows Warnings About Syft / OSV-Scanner / ScanCode
- **Expected behavior:** In `SCAN_MODE=lite`, external binaries are intentionally absent to fit within Render Free limits. Genuine packages and vulnerabilities are still fetched from manifests/lockfiles and live `api.osv.dev`, while unsupported engines are reported honestly. Deploy `render.full.yaml` for all three CLI engines.

## 8. First Request After Idle Takes 30–50 Seconds
- **Cause:** Render Free web services sleep after 15 minutes of inactivity.
- **Fix:** Expected on free tier; upgrade `supplyshield-api` to `starter` (always-on) for zero cold starts.

## 9. Live Scan Progress (`EventSource`) Disconnects Briefly
- **Behavior:** `ScanDetailPage` automatically falls back to polling `/api/scans/:id/events?stream=false` if SSE is interrupted by a proxy timeout or network blip.

## 10. Large ZIP Rejected with `413`
- **Cause:** Exceeds `MAX_ZIP_UPLOAD_SIZE_MB` (default `25` MiB in free mode, `128` MiB in full mode).
- **Fix:** Exclude `node_modules/`, `.git/`, and build caches before zipping, or increase limits on a paid instance with sufficient memory/disk.
