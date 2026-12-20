-- Migration 005: Targeted performance indexes for vulnerability & dependency queries

CREATE INDEX IF NOT EXISTS idx_vuln_occ_scan_sev ON vulnerability_occurrences (scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_components_scan_direct ON components (scan_id, is_direct);
CREATE INDEX IF NOT EXISTS idx_scans_latest_completed ON scans (project_id, completed_at DESC NULLS LAST, created_at DESC)
    WHERE status IN ('completed', 'completed_with_warnings');
