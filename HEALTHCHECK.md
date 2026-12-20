# SupplyShield — Health Check & Readiness Documentation

SupplyShield exposes three unthrottled monitoring endpoints for Render, load balancers, Docker, and uptime monitors.

## Endpoints

### 1. `GET /healthz` — Liveness Probe
- **Purpose:** Verifies the HTTP server process is alive and responsive. Does **not** hit PostgreSQL or R2 so transient DB/storage hiccups won't trigger unnecessary container restart loops.
- **Auth / Rate Limit:** Exempt from `OperatorAccess` and `RateLimiter`.
- **Recommended Render Free `healthCheckPath`:** `/healthz`.
- **Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "supplyshield-api",
  "scan_mode": "lite",
  "timestamp": "2026-12-21T02:00:00Z"
}
```

### 2. `GET /readyz` — Readiness Probe
- **Purpose:** Verifies both PostgreSQL connectivity (`pool.Ping`) and artifact storage health (`R2` bucket `HEAD` or local artifact directory check).
- **Auth / Rate Limit:** Exempt from `OperatorAccess` and `RateLimiter`.
- **Recommended Paid Production `healthCheckPath`:** `/readyz`.
- **Response (`200 OK` when ready, `503 Service Unavailable` when degraded):**
```json
{
  "status": "ready",
  "service": "supplyshield-api",
  "database": true,
  "storage": true,
  "storage_backend": "r2",
  "scan_mode": "full",
  "embedded_worker": false,
  "timestamp": "2026-12-21T02:00:00Z"
}
```

### 3. `GET /api/health` — Operational Status
- **Purpose:** Detailed status consumed by the SupplyShield UI and operators, including queued job count and last active worker heartbeat.
- **Auth / Rate Limit:** Exempt from `RateLimiter`; protected by `OperatorAccess` when `SUPPLYSHIELD_PASSWORD` is configured.
- **Response (`200 OK` / `503 Service Unavailable`):**
```json
{
  "status": "healthy",
  "service": "supplyshield-api",
  "database": true,
  "storage": true,
  "storage_backend": "r2",
  "scan_mode": "lite",
  "embedded_worker": true,
  "queued_jobs": 0,
  "last_worker_heartbeat": null,
  "timestamp": "2026-12-21T02:00:00Z"
}
```

## Credential Safety
None of the health endpoints return database URLs, R2 bucket names, access keys, internal filesystem paths, or raw driver errors.
