# Security & Privacy Model

SupplyShield treats all submitted repositories, ZIP archives, and SBOM files as **untrusted input**.

## Controls Implemented

- **No arbitrary code execution**: Repositories are never built, installed, or executed. No `git` hooks are invoked. Subprocesses are executed strictly via argument arrays (`exec.CommandContext`), never via shells.
- **Container hardening**: `api`, `worker`, and `frontend` run as non-root users. No Docker socket is mounted. `no-new-privileges:true` and `cap_drop: [ALL]` are enabled on `api` and `worker`.
- **Archive safety**: ZIP and tarball extractors enforce upload size limits, extracted byte limits, file count limits, compression-ratio limits (ZIP bomb protection), strict path-traversal rejection, and symlink/device rejection.
- **SSRF & URL validation**: GitHub repository URLs must use HTTPS on `github.com` with no embedded credentials, custom ports, queries, or fragments. The HTTP client validates resolved IPs to block loopback, private RFC1918, link-local, CGNAT, and cloud metadata ranges, and restricts redirects to allowlisted GitHub HTTPS hosts.
- **Workspace hygiene**: Each scan uses an isolated UUID workspace directory removed unconditionally via `defer` after completion or failure. Full repositories are never stored in PostgreSQL.
- **Secrets & logging**: Structured JSON logs redact sensitive keys (`password`, `token`, `secret`, `authorization`, `database_url`). Environment secrets live in `.env` (gitignored).
- **Network binding**: Docker Compose binds to `127.0.0.1:8082` by default.
- **API protections**: Per-IP token bucket rate limiting, strict security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`), and configurable CORS origins.

## Outbound Egress Note

The `worker` container needs outbound HTTPS access to:
- `github.com` / `api.github.com` / `codeload.github.com` (for public GitHub repository scans)
- `api.osv.dev` (for OSV-Scanner vulnerability lookups and advisory enrichment)

Docker Compose bridge networking permits outbound egress by default; in restricted enterprise environments, configure an explicit egress proxy or firewall allowlist for those hosts. When outbound intelligence endpoints are unreachable, SupplyShield reports explicit `completed_with_warnings` status rather than fabricating results.

## Access and retention

Set a strong unique `SUPPLYSHIELD_PASSWORD` in the server environment to require Basic authentication as `operator` on API requests, including downloads and events. An empty value leaves the API open. Use TLS and a separate access gateway for any remote access. The proxy must preserve the public Host header. Browser writes with a mismatched Origin are rejected. API clients without an Origin still require configured authentication.

The identity is shared. Audit records use the local actor label. The application has no individual user roles, tenant isolation, or automated credential rotation. Protect the database, artifact volume, Docker control plane and backups separately. Source uploads, pre-deduplication OSV evidence, scan reports and SBOMs persist after project archival. Treat them as sensitive data. A GitHub token, when supplied, is shared by the worker. Leave it empty for public-only use.
