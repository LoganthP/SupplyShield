-- Migration 004: Scan progress telemetry, license file content-hash cache, and license-only retry lineage

ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS stage_progress JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS parent_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS retry_scope TEXT NOT NULL DEFAULT 'full';

CREATE INDEX IF NOT EXISTS idx_scans_parent_scan_id ON scans (parent_scan_id) WHERE parent_scan_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS license_file_cache (
    file_sha256 TEXT NOT NULL,
    file_path TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    spdx_expression TEXT NOT NULL DEFAULT '',
    license_key TEXT NOT NULL DEFAULT '',
    confidence NUMERIC(5,2) NOT NULL DEFAULT 0,
    evidence_excerpt TEXT NOT NULL DEFAULT '',
    copyright_holders JSONB NOT NULL DEFAULT '[]'::jsonb,
    has_errors BOOLEAN NOT NULL DEFAULT FALSE,
    cached_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (file_sha256, file_path, scanner_version, config_hash)
);

CREATE INDEX IF NOT EXISTS idx_license_file_cache_sha ON license_file_cache (file_sha256);
CREATE INDEX IF NOT EXISTS idx_license_file_cache_cached_at ON license_file_cache (cached_at);
