-- SupplyShield Schema v1
-- Real Software Supply Chain Security & Dependency Intelligence Platform

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL CHECK (source_type IN ('github', 'zip', 'sbom')),
    repository_url TEXT,
    owner TEXT,
    repo_name TEXT,
    provider TEXT,
    default_branch TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_projects_updated_at ON projects (updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_repo_url_unique
    ON projects (LOWER(repository_url)) WHERE repository_url IS NOT NULL AND repository_url <> '';

CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN (
        'queued',
        'preparing_workspace',
        'detecting_ecosystems',
        'extracting_dependencies',
        'generating_sbom',
        'analyzing_vulnerabilities',
        'inspecting_licenses',
        'normalizing_results',
        'finalizing_report',
        'completed',
        'completed_with_warnings',
        'failed',
        'cancelled'
    )),
    source_type TEXT NOT NULL CHECK (source_type IN ('github', 'zip', 'sbom')),
    source_ref TEXT,
    commit_sha TEXT,
    options JSONB NOT NULL DEFAULT '{}'::jsonb,
    scanner_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_score NUMERIC(5,2),
    risk_grade TEXT,
    risk_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    policy_version TEXT NOT NULL DEFAULT '1.0.0',
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message TEXT,
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    duration_ms BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_project_created ON scans (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans (status);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);

CREATE TABLE IF NOT EXISTS scan_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL CHECK (source_type IN ('github', 'zip', 'sbom')),
    original_filename TEXT,
    repository_url TEXT,
    branch TEXT,
    commit_sha TEXT,
    artifact_path TEXT,
    sha256_hash TEXT,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 2,
    worker_id TEXT,
    lease_expires_at TIMESTAMPTZ,
    heartbeat_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_claimable ON scan_jobs (status, next_run_at, lease_expires_at);

CREATE TABLE IF NOT EXISTS scan_events (
    id BIGSERIAL PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('info', 'warn', 'error')),
    message TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_events_scan_id ON scan_events (scan_id, id ASC);

CREATE TABLE IF NOT EXISTS ecosystems (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    package_manager TEXT,
    support_level TEXT NOT NULL CHECK (support_level IN ('supported', 'partial', 'unsupported')),
    manifest_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    lockfile_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT,
    component_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, name, package_manager)
);

CREATE INDEX IF NOT EXISTS idx_ecosystems_scan_id ON ecosystems (scan_id);

CREATE TABLE IF NOT EXISTS components (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    bom_ref TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT 'unknown',
    purl TEXT,
    component_type TEXT NOT NULL DEFAULT 'library',
    supplier TEXT,
    hashes JSONB NOT NULL DEFAULT '{}'::jsonb,
    licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_direct BOOLEAN NOT NULL DEFAULT FALSE,
    depth INT,
    is_dev BOOLEAN NOT NULL DEFAULT FALSE,
    manifest_path TEXT,
    source_scanner TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, bom_ref)
);

CREATE INDEX IF NOT EXISTS idx_components_scan_id ON components (scan_id);
CREATE INDEX IF NOT EXISTS idx_components_scan_pkg ON components (scan_id, ecosystem, name, version);
CREATE INDEX IF NOT EXISTS idx_components_purl ON components (purl) WHERE purl IS NOT NULL;

CREATE TABLE IF NOT EXISTS dependency_relationships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    parent_bom_ref TEXT NOT NULL,
    child_bom_ref TEXT NOT NULL,
    relationship_type TEXT NOT NULL DEFAULT 'depends_on',
    source_scanner TEXT NOT NULL,
    UNIQUE (scan_id, parent_bom_ref, child_bom_ref, relationship_type)
);

CREATE INDEX IF NOT EXISTS idx_dep_rel_scan ON dependency_relationships (scan_id);
CREATE INDEX IF NOT EXISTS idx_dep_rel_parent ON dependency_relationships (scan_id, parent_bom_ref);
CREATE INDEX IF NOT EXISTS idx_dep_rel_child ON dependency_relationships (scan_id, child_bom_ref);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    primary_id TEXT NOT NULL UNIQUE,
    aliases JSONB NOT NULL DEFAULT '[]'::jsonb,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    cvss_score NUMERIC(4,1),
    cvss_vector TEXT,
    cvss_source TEXT,
    published_at TIMESTAMPTZ,
    modified_at TIMESTAMPTZ,
    references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_name TEXT NOT NULL DEFAULT 'OSV',
    raw_enrichment JSONB NOT NULL DEFAULT '{}'::jsonb,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities (severity);

CREATE TABLE IF NOT EXISTS vulnerability_occurrences (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    component_id UUID REFERENCES components(id) ON DELETE SET NULL,
    package_name TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    purl TEXT,
    manifest_path TEXT,
    is_direct BOOLEAN NOT NULL DEFAULT FALSE,
    dependency_path JSONB NOT NULL DEFAULT '[]'::jsonb,
    affected_range TEXT,
    fixed_version TEXT,
    fix_available BOOLEAN NOT NULL DEFAULT FALSE,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    cvss_score NUMERIC(4,1),
    scanner_name TEXT NOT NULL,
    scanner_version TEXT,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    remediation JSONB NOT NULL DEFAULT '{}'::jsonb,
    fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_vuln_occ_scan ON vulnerability_occurrences (scan_id);
CREATE INDEX IF NOT EXISTS idx_vuln_occ_project ON vulnerability_occurrences (project_id);
CREATE INDEX IF NOT EXISTS idx_vuln_occ_severity ON vulnerability_occurrences (severity);
CREATE INDEX IF NOT EXISTS idx_vuln_occ_pkg ON vulnerability_occurrences (package_name, ecosystem);
CREATE INDEX IF NOT EXISTS idx_vuln_occ_vuln ON vulnerability_occurrences (vulnerability_id);

CREATE TABLE IF NOT EXISTS triage_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    occurrence_id UUID NOT NULL UNIQUE REFERENCES vulnerability_occurrences(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'accepted_risk', 'false_positive', 'resolved')),
    reason TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'local-user',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_triage_project_fp ON triage_decisions (project_id, fingerprint);

CREATE TABLE IF NOT EXISTS licenses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    spdx_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('permissive', 'weak_copyleft', 'strong_copyleft', 'proprietary', 'public_domain', 'unknown')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS license_occurrences (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    component_id UUID REFERENCES components(id) ON DELETE SET NULL,
    package_name TEXT NOT NULL,
    package_version TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT 'unknown',
    spdx_id TEXT NOT NULL,
    license_expression TEXT NOT NULL,
    detection_source TEXT NOT NULL,
    confidence NUMERIC(5,2),
    evidence_path TEXT,
    evidence_excerpt TEXT,
    copyright_holders JSONB NOT NULL DEFAULT '[]'::jsonb,
    policy_status TEXT NOT NULL CHECK (policy_status IN ('allowed', 'review_required', 'restricted', 'denied', 'unknown')),
    conflict_reason TEXT,
    suggested_action TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_occ_scan ON license_occurrences (scan_id);
CREATE INDEX IF NOT EXISTS idx_license_occ_policy ON license_occurrences (scan_id, policy_status);

CREATE TABLE IF NOT EXISTS sboms (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('cyclonedx-json', 'spdx-json')),
    spec_version TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL DEFAULT '',
    tool_version TEXT NOT NULL DEFAULT '',
    component_count INT NOT NULL DEFAULT 0,
    relationship_count INT NOT NULL DEFAULT 0,
    content_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    artifact_path TEXT NOT NULL,
    validation_status TEXT NOT NULL DEFAULT 'valid',
    validation_notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, format)
);

CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('json', 'csv', 'html')),
    artifact_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    content_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, format)
);

CREATE TABLE IF NOT EXISTS security_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    version TEXT NOT NULL DEFAULT '1.0.0',
    allowed_licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
    review_licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
    restricted_licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
    denied_licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_weights JSONB NOT NULL DEFAULT '{}'::jsonb,
    notes TEXT NOT NULL DEFAULT 'Configurable organizational policy. Not legal advice.',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed only the default configurable policy configuration (never fake scan/vulnerability data).
INSERT INTO security_policies (
    name,
    version,
    allowed_licenses,
    review_licenses,
    restricted_licenses,
    denied_licenses,
    risk_weights,
    notes
) VALUES (
    'default',
    '1.0.0',
    '["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "0BSD", "CC0-1.0", "Zlib", "BlueOak-1.0.0", "MIT-0"]'::jsonb,
    '["MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "EPL-2.0", "CDDL-1.0", "CC-BY-4.0"]'::jsonb,
    '["GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "GPL-2.0", "GPL-3.0"]'::jsonb,
    '["AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-3.0", "SSPL-1.0", "BSL-1.1"]'::jsonb,
    '{
        "critical_vuln_weight": 20,
        "high_vuln_weight": 10,
        "medium_vuln_weight": 4,
        "low_vuln_weight": 1,
        "direct_vuln_multiplier": 1.25,
        "unfixed_vuln_multiplier": 1.15,
        "denied_license_weight": 12,
        "restricted_license_weight": 6,
        "unknown_license_weight": 1,
        "missing_metadata_weight": 0.5,
        "max_score": 100
    }'::jsonb,
    'Configurable default policy. Policy classifications assist engineering review and do not constitute legal advice.'
) ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS osv_cache (
    vuln_id TEXT PRIMARY KEY,
    payload JSONB NOT NULL,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osv_cache_expires ON osv_cache (expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    actor TEXT NOT NULL DEFAULT 'local-user',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);
