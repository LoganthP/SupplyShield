export interface ScanOptions {
  vulnerability_analysis: boolean;
  sbom_generation: boolean;
  license_analysis: boolean;
  include_dev_dependencies: boolean;
  dependency_graph: boolean;
  deep_analysis: boolean;
}

export interface ScanSummary {
  total_components: number;
  direct_components: number;
  transitive_components: number;
  ecosystem_count: number;
  total_vulnerabilities: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  fixable_vulnerabilities: number;
  license_findings: number;
  license_allowed: number;
  license_review: number;
  license_restricted: number;
  license_denied: number;
  license_unknown: number;
  license_not_inspected?: number;
  missing_metadata: number;
  relationship_count: number;
  ecosystem_breakdown?: Record<string, number>;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  source_type: 'github' | 'zip' | 'sbom';
  repository_url?: string;
  owner?: string;
  repo_name?: string;
  provider?: string;
  default_branch?: string;
  created_at: string;
  updated_at: string;
  latest_scan_id?: string;
  latest_status?: string;
  latest_risk_score?: number;
  latest_risk_grade?: string;
  latest_scan_date?: string;
  scan_count: number;
  latest_summary?: ScanSummary;
}

export interface LicenseStageProgress {
  status?: 'running' | 'completed' | 'incomplete' | 'timed_out' | 'failed' | 'cancelled';
  files_discovered?: number;
  files_eligible?: number;
  files_processed?: number;
  files_remaining?: number;
  files_skipped?: number;
  skipped_by_reason?: Record<string, number>;
  cache_hits?: number;
  dedup_hits?: number;
  batches_completed?: number;
  batches_total?: number;
  current_operation?: string;
  started_at?: string;
  last_activity_at?: string;
  elapsed_ms?: number;
  detections_found?: number;
  error_files?: number;
  config_hash?: string;
  scanner_version?: string;
  cache_enabled?: boolean;
}

export interface ScanStageProgress {
  license_stage_status?: string;
  retry_scope?: string;
  licenses?: LicenseStageProgress;
}

export interface Scan {
  id: string;
  project_id: string;
  project_name?: string;
  status: string;
  source_type: 'github' | 'zip' | 'sbom';
  source_ref?: string;
  commit_sha?: string;
  options: ScanOptions;
  scanner_versions: Record<string, string>;
  summary: ScanSummary;
  risk_score?: number;
  risk_grade?: string;
  risk_breakdown: Record<string, unknown>;
  policy_version: string;
  warnings: string[];
  error_message?: string;
  cancel_requested: boolean;
  stage_progress?: ScanStageProgress;
  last_heartbeat_at?: string;
  parent_scan_id?: string;
  retry_scope?: string;
  started_at?: string;
  completed_at?: string;
  duration_ms?: number;
  created_at: string;
  updated_at: string;
}

export interface ScanEvent {
  id: number;
  scan_id: string;
  stage: string;
  level: 'info' | 'warn' | 'error';
  message: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface EcosystemInfo {
  id: string;
  scan_id: string;
  name: string;
  package_manager: string;
  support_level: 'supported' | 'partial' | 'unsupported';
  manifest_paths: string[];
  lockfile_paths: string[];
  notes: string;
  component_count: number;
}

export interface ComponentNode {
  id: string;
  scan_id: string;
  bom_ref: string;
  name: string;
  version: string;
  ecosystem: string;
  purl?: string;
  component_type: string;
  supplier?: string;
  hashes: Record<string, string>;
  licenses: string[];
  is_direct: boolean;
  depth?: number;
  is_dev: boolean;
  manifest_path?: string;
  source_scanner: string;
  vuln_count: number;
  max_severity?: string;
  metadata: Record<string, unknown>;
}

export interface DependencyEdge {
  parent_bom_ref: string;
  child_bom_ref: string;
  relationship_type: string;
  source_scanner: string;
}

export interface VulnerabilityReference {
  type: string;
  url: string;
}

export interface VulnerabilityFinding {
  id: string;
  scan_id: string;
  project_id: string;
  project_name?: string;
  primary_id: string;
  aliases: string[];
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  cvss_score?: number;
  cvss_vector?: string;
  cvss_source?: string;
  published_at?: string;
  modified_at?: string;
  references: VulnerabilityReference[];
  package_name: string;
  installed_version: string;
  ecosystem: string;
  purl?: string;
  manifest_path?: string;
  is_direct: boolean;
  dependency_path: string[];
  affected_range?: string;
  fixed_version?: string;
  fix_available: boolean;
  scanner_name: string;
  scanner_version?: string;
  evidence: Record<string, unknown>;
  remediation: {
    verified_fix?: boolean;
    installed?: string;
    fixed_version?: string;
    manifest_path?: string;
    recommendation?: string;
    command?: string;
  };
  fingerprint: string;
  triage_status: 'open' | 'in_progress' | 'accepted_risk' | 'false_positive' | 'resolved';
  triage_reason: string;
  triage_updated_at?: string;
  created_at: string;
}

export interface LicenseFinding {
  id: string;
  scan_id: string;
  package_name: string;
  package_version: string;
  ecosystem: string;
  spdx_id: string;
  license_expression: string;
  detection_source: string;
  confidence?: number;
  evidence_path?: string;
  evidence_excerpt?: string;
  copyright_holders: string[];
  policy_status: 'allowed' | 'review_required' | 'restricted' | 'denied' | 'unknown';
  conflict_reason?: string;
  suggested_action?: string;
}

export interface SBOMMeta {
  id: string;
  scan_id: string;
  project_name?: string;
  format: 'cyclonedx-json' | 'spdx-json';
  spec_version: string;
  tool_name: string;
  tool_version: string;
  component_count: number;
  relationship_count: number;
  content_hash: string;
  size_bytes: number;
  validation_status: string;
  validation_notes: string[];
  created_at: string;
}

export interface ReportMeta {
  id: string;
  scan_id: string;
  project_name?: string;
  scan_status?: string;
  risk_score?: number;
  risk_grade?: string;
  format: 'json' | 'csv' | 'html';
  size_bytes: number;
  content_hash: string;
  created_at: string;
}

export interface RiskWeights {
  critical_vuln_weight: number;
  high_vuln_weight: number;
  medium_vuln_weight: number;
  low_vuln_weight: number;
  direct_vuln_multiplier: number;
  unfixed_vuln_multiplier: number;
  denied_license_weight: number;
  restricted_license_weight: number;
  unknown_license_weight: number;
  missing_metadata_weight: number;
  max_score: number;
}

export interface SecurityPolicy {
  id: string;
  name: string;
  version: string;
  allowed_licenses: string[];
  review_licenses: string[];
  restricted_licenses: string[];
  denied_licenses: string[];
  risk_weights: RiskWeights;
  notes: string;
  updated_at: string;
}

export interface TrendPoint {
  scan_id: string;
  project_name: string;
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  risk_score: number;
}

export interface DashboardStats {
  total_projects: number;
  total_completed_scans: number;
  total_dependencies: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  medium_vulnerabilities: number;
  low_vulnerabilities: number;
  unknown_vulnerabilities: number;
  license_violations: number;
  projects_requiring_attention: Project[];
  recent_scans: Scan[];
  vulnerability_trend: TrendPoint[];
  ecosystem_distribution: Record<string, number>;
}
