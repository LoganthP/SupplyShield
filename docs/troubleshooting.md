# Troubleshooting

### Port 8082 is already in use
Change `APP_PORT` in `.env` (for example `APP_PORT=8090`), update `CORS_ALLOWED_ORIGINS` to match, and re-run:
```bash
docker compose up -d
```

### Worker reports OSV.dev or GitHub unreachable
Verify the `worker` container has outbound HTTPS access to `api.osv.dev` and `api.github.com`. If behind a corporate proxy, pass `HTTPS_PROXY` and `HTTP_PROXY` environment variables to the `worker` service. Scans will still record `completed_with_warnings` with valid results from offline engines (Syft & ScanCode).

### ZIP upload returns HTTP 413
Refresh the scan page to load the current uploader. Check `GET /api/uploads/limits` for the active limits in bytes. The browser sends ZIPs above 8 MiB in parts, so any upstream proxy must accept at least 8 MiB per request. The default ZIP limit is 128 MiB compressed and 200 MiB extracted.

### Large scans time out during license inspection
ScanCode Toolkit checks license text and copyright statements across source files. Docker Compose allows 900 seconds per scan and runs one scan at a time under the 2 GiB worker limit. Existing installations may still have a 300-second deadline in `.env`. Set `SCAN_TIMEOUT_SECONDS=900` and `WORKER_CONCURRENCY=1`, then run `docker compose up -d worker` when the queue is idle.

### Database readiness / credentials mismatch
If you changed `POSTGRES_PASSWORD` after the first startup, PostgreSQL keeps the old password inside the existing `postgres_data` volume. Either restore the matching password or run `docker compose down -v` *(warning: deletes all stored scan data)* and start fresh.

### Inspecting service health & logs
```bash
docker compose ps
docker compose logs -f api worker
curl http://localhost:8082/api/health
```
