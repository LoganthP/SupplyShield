# SupplyShield REST API

All endpoints are served under `/api` via the Nginx reverse proxy (`http://localhost:8082/api/...`). Machine-readable OpenAPI metadata is exposed at `GET /api/openapi.json`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/uploads/limits` | ZIP, extracted, SBOM and part size limits in bytes |
| `POST` | `/api/uploads/zip?size={bytes}&offset={bytes}` | Stage a sequential ZIP part |
| `GET` | `/api/health` | API, PostgreSQL connectivity, queued job count, and latest worker heartbeat |
| `GET` | `/api/dashboard` | Live aggregated metrics from latest completed scan per project |
| `GET` | `/api/projects` | List projects with latest scan summary and risk score |
| `POST` | `/api/projects` | Register a project |
| `GET` | `/api/projects/{id}` | Get project details |
| `DELETE` | `/api/projects/{id}` | Archive project and retain evidence. The legacy deleted flag indicates removal from the active list. |
| `GET` | `/api/projects/{id}/history` | Persistent scan history for project |
| `GET` | `/api/projects/{id}/compare?base={id}&target={id}` | Compare two completed scans (introduced/resolved vulns, dependency drift) |
| `GET` | `/api/scans` | List recent scans |
| `POST` | `/api/scans` | Create & enqueue scan (JSON for GitHub URL, `multipart/form-data` for ZIP/SBOM) |
| `GET` | `/api/scans/{id}` | Scan details, summary, warnings, risk breakdown, scanner versions |
| `POST` | `/api/scans/{id}/cancel` | Request cancellation |
| `POST` | `/api/scans/{id}/retry` | Create a new queued scan from a terminal scan. Follow the returned ID. |
| `GET` | `/api/scans/{id}/events` | Server-Sent Events (`Accept: text/event-stream`) or JSON array (`?stream=false`) |
| `GET` | `/api/scans/{id}/ecosystems` | Detected ecosystems and support coverage |
| `GET` | `/api/scans/{id}/vulnerabilities` | Filtered/paginated findings for a scan |
| `GET` | `/api/scans/{id}/dependencies` | Components and real dependency edges |
| `GET` | `/api/scans/{id}/licenses` | License detections and policy classifications |
| `GET` | `/api/scans/{id}/sbom` | SBOM metadata records for a scan |
| `GET` | `/api/scans/{id}/sbom/download?format=cyclonedx-json\|spdx-json` | Download or preview (`&preview=true`) SBOM |
| `GET` | `/api/scans/{id}/reports/{json\|csv\|html}` | Download scan report by scan and format |
| `GET` | `/api/vulnerabilities` | Cross-project search/filter/sort/paginate over latest completed scans |
| `GET` | `/api/vulnerabilities/{id}` | Full vulnerability occurrence detail |
| `PATCH` | `/api/findings/{id}/triage` | Record triage decision (`reason` required for `accepted_risk` / `false_positive`) |
| `GET` | `/api/reports` | List all generated reports |
| `GET` | `/api/reports/{id}` | Download report by report ID |
| `GET` | `/api/policies` | Read default configurable license & risk policy |
| `PUT` | `/api/policies` | Update configurable license & risk policy |
| `GET` | `/api/audit-logs` | Read recent audit events |

## Large ZIP uploads

The browser uses multipart for small archives. Above the advertised part size, send sequential binary parts of that size, except for the shorter final part. Start at offset zero without an upload ID. Supply the returned ID in the X-Upload-ID header on subsequent parts. The received byte count is the next offset. Complete the upload with a multipart POST to /api/scans using source_type=zip, upload_id and filename in place of the file field. The API validates length, order and signature. Only the final scan request queues work.

Upload IDs are single-use and expire after ten minutes of inactivity. Staging is local to one API process with up to six simultaneous uploads. Restart an interrupted upload from the beginning. Multiple API replicas would need sticky routing or shared staging. The ZIP default is 128 MiB, controlled by MAX_ZIP_UPLOAD_SIZE_MB. The direct multipart Nginx request limit is 130 MiB including form overhead. SBOM uploads use MAX_UPLOAD_SIZE_MB. Extraction limits apply independently.
