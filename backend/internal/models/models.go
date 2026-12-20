package models

import "time"

type ScanOptions struct {
	VulnerabilityAnalysis bool `json:"vulnerability_analysis"`
	SBOMGeneration        bool `json:"sbom_generation"`
	LicenseAnalysis       bool `json:"license_analysis"`
	IncludeDevDeps        bool `json:"include_dev_dependencies"`
	DependencyGraph       bool `json:"dependency_graph"`
	DeepAnalysis          bool `json:"deep_analysis"`
}

func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		VulnerabilityAnalysis: true,
		SBOMGeneration:        true,
		LicenseAnalysis:       true,
		IncludeDevDeps:        true,
		DependencyGraph:       true,
		DeepAnalysis:          false,
	}
}

type ScanSummary struct {
	TotalComponents    int            `json:"total_components"`
	DirectComponents   int            `json:"direct_components"`
	TransitiveCount    int            `json:"transitive_components"`
	EcosystemCount     int            `json:"ecosystem_count"`
	TotalVulns         int            `json:"total_vulnerabilities"`
	CriticalVulns      int            `json:"critical"`
	HighVulns          int            `json:"high"`
	MediumVulns        int            `json:"medium"`
	LowVulns           int            `json:"low"`
	UnknownVulns       int            `json:"unknown"`
	FixableVulns       int            `json:"fixable_vulnerabilities"`
	LicenseFindings    int            `json:"license_findings"`
	LicenseAllowed     int            `json:"license_allowed"`
	LicenseReview      int            `json:"license_review"`
	LicenseRestricted  int            `json:"license_restricted"`
	LicenseDenied      int            `json:"license_denied"`
	NotInspected       int            `json:"license_not_inspected"`
	LicenseUnknown     int            `json:"license_unknown"`
	MissingMetadata    int            `json:"missing_metadata"`
	RelationshipCount  int            `json:"relationship_count"`
	EcosystemBreakdown map[string]int `json:"ecosystem_breakdown,omitempty"`
}

type Project struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	Description    string       `json:"description"`
	SourceType     string       `json:"source_type"`
	RepositoryURL  *string      `json:"repository_url,omitempty"`
	Owner          *string      `json:"owner,omitempty"`
	RepoName       *string      `json:"repo_name,omitempty"`
	Provider       *string      `json:"provider,omitempty"`
	DefaultBranch  *string      `json:"default_branch,omitempty"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
	LatestScanID   *string      `json:"latest_scan_id,omitempty"`
	LatestStatus   *string      `json:"latest_status,omitempty"`
	LatestRisk     *float64     `json:"latest_risk_score,omitempty"`
	LatestGrade    *string      `json:"latest_risk_grade,omitempty"`
	LatestScanDate *time.Time   `json:"latest_scan_date,omitempty"`
	ScanCount      int          `json:"scan_count"`
	VulnSummary    *ScanSummary `json:"latest_summary,omitempty"`
}

type Scan struct {
	ID              string            `json:"id"`
	ProjectID       string            `json:"project_id"`
	ProjectName     string            `json:"project_name,omitempty"`
	Status          string            `json:"status"`
	SourceType      string            `json:"source_type"`
	SourceRef       *string           `json:"source_ref,omitempty"`
	CommitSHA       *string           `json:"commit_sha,omitempty"`
	Options         ScanOptions       `json:"options"`
	ScannerVersions map[string]string `json:"scanner_versions"`
	Summary         ScanSummary       `json:"summary"`
	RiskScore       *float64          `json:"risk_score,omitempty"`
	RiskGrade       *string           `json:"risk_grade,omitempty"`
	RiskBreakdown   map[string]any    `json:"risk_breakdown"`
	PolicyVersion   string            `json:"policy_version"`
	Warnings        []string          `json:"warnings"`
	ErrorMessage    *string           `json:"error_message,omitempty"`
	CancelRequested bool              `json:"cancel_requested"`
	StageProgress   map[string]any    `json:"stage_progress"`
	LastHeartbeatAt *time.Time        `json:"last_heartbeat_at,omitempty"`
	ParentScanID    *string           `json:"parent_scan_id,omitempty"`
	RetryScope      string            `json:"retry_scope"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	CompletedAt     *time.Time        `json:"completed_at,omitempty"`
	DurationMS      *int64            `json:"duration_ms,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

type ScanEvent struct {
	ID        int64          `json:"id"`
	ScanID    string         `json:"scan_id"`
	Stage     string         `json:"stage"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Details   map[string]any `json:"details"`
	CreatedAt time.Time      `json:"created_at"`
}

type EcosystemInfo struct {
	ID             string   `json:"id"`
	ScanID         string   `json:"scan_id"`
	Name           string   `json:"name"`
	PackageManager string   `json:"package_manager"`
	SupportLevel   string   `json:"support_level"`
	ManifestPaths  []string `json:"manifest_paths"`
	LockfilePaths  []string `json:"lockfile_paths"`
	Notes          string   `json:"notes"`
	ComponentCount int      `json:"component_count"`
}

type Component struct {
	ID            string            `json:"id"`
	ScanID        string            `json:"scan_id"`
	BOMRef        string            `json:"bom_ref"`
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Ecosystem     string            `json:"ecosystem"`
	PURL          *string           `json:"purl,omitempty"`
	ComponentType string            `json:"component_type"`
	Supplier      *string           `json:"supplier,omitempty"`
	Hashes        map[string]string `json:"hashes"`
	Licenses      []string          `json:"licenses"`
	IsDirect      bool              `json:"is_direct"`
	Depth         *int              `json:"depth,omitempty"`
	IsDev         bool              `json:"is_dev"`
	ManifestPath  *string           `json:"manifest_path,omitempty"`
	SourceScanner string            `json:"source_scanner"`
	VulnCount     int               `json:"vuln_count"`
	MaxSeverity   string            `json:"max_severity,omitempty"`
	Metadata      map[string]any    `json:"metadata"`
}

type DependencyEdge struct {
	ParentBOMRef     string `json:"parent_bom_ref"`
	ChildBOMRef      string `json:"child_bom_ref"`
	RelationshipType string `json:"relationship_type"`
	SourceScanner    string `json:"source_scanner"`
}

type VulnerabilityReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type VulnerabilityFinding struct {
	ID               string                   `json:"id"`
	ScanID           string                   `json:"scan_id"`
	ProjectID        string                   `json:"project_id"`
	ProjectName      string                   `json:"project_name,omitempty"`
	PrimaryID        string                   `json:"primary_id"`
	Aliases          []string                 `json:"aliases"`
	Title            string                   `json:"title"`
	Description      string                   `json:"description"`
	Severity         string                   `json:"severity"`
	CVSSScore        *float64                 `json:"cvss_score,omitempty"`
	CVSSVector       *string                  `json:"cvss_vector,omitempty"`
	CVSSSource       *string                  `json:"cvss_source,omitempty"`
	PublishedAt      *time.Time               `json:"published_at,omitempty"`
	ModifiedAt       *time.Time               `json:"modified_at,omitempty"`
	References       []VulnerabilityReference `json:"references"`
	PackageName      string                   `json:"package_name"`
	InstalledVersion string                   `json:"installed_version"`
	Ecosystem        string                   `json:"ecosystem"`
	PURL             *string                  `json:"purl,omitempty"`
	ManifestPath     *string                  `json:"manifest_path,omitempty"`
	IsDirect         bool                     `json:"is_direct"`
	DependencyPath   []string                 `json:"dependency_path"`
	AffectedRange    *string                  `json:"affected_range,omitempty"`
	FixedVersion     *string                  `json:"fixed_version,omitempty"`
	FixAvailable     bool                     `json:"fix_available"`
	ScannerName      string                   `json:"scanner_name"`
	ScannerVersion   *string                  `json:"scanner_version,omitempty"`
	Evidence         map[string]any           `json:"evidence"`
	Remediation      map[string]any           `json:"remediation"`
	Fingerprint      string                   `json:"fingerprint"`
	TriageStatus     string                   `json:"triage_status"`
	TriageReason     string                   `json:"triage_reason"`
	TriageUpdatedAt  *time.Time               `json:"triage_updated_at,omitempty"`
	CreatedAt        time.Time                `json:"created_at"`
}

type LicenseFinding struct {
	ID                string   `json:"id"`
	ScanID            string   `json:"scan_id"`
	PackageName       string   `json:"package_name"`
	PackageVersion    string   `json:"package_version"`
	Ecosystem         string   `json:"ecosystem"`
	SPDXID            string   `json:"spdx_id"`
	LicenseExpression string   `json:"license_expression"`
	DetectionSource   string   `json:"detection_source"`
	Confidence        *float64 `json:"confidence,omitempty"`
	EvidencePath      *string  `json:"evidence_path,omitempty"`
	EvidenceExcerpt   *string  `json:"evidence_excerpt,omitempty"`
	CopyrightHolders  []string `json:"copyright_holders"`
	PolicyStatus      string   `json:"policy_status"`
	ConflictReason    *string  `json:"conflict_reason,omitempty"`
	SuggestedAction   *string  `json:"suggested_action,omitempty"`
}

type SBOMMeta struct {
	ID                string    `json:"id"`
	ScanID            string    `json:"scan_id"`
	Format            string    `json:"format"`
	SpecVersion       string    `json:"spec_version"`
	ToolName          string    `json:"tool_name"`
	ToolVersion       string    `json:"tool_version"`
	ComponentCount    int       `json:"component_count"`
	RelationshipCount int       `json:"relationship_count"`
	ContentHash       string    `json:"content_hash"`
	SizeBytes         int64     `json:"size_bytes"`
	ValidationStatus  string    `json:"validation_status"`
	ValidationNotes   []string  `json:"validation_notes"`
	CreatedAt         time.Time `json:"created_at"`
}

type ReportMeta struct {
	ID          string    `json:"id"`
	ScanID      string    `json:"scan_id"`
	Format      string    `json:"format"`
	SizeBytes   int64     `json:"size_bytes"`
	ContentHash string    `json:"content_hash"`
	CreatedAt   time.Time `json:"created_at"`
}

type RiskWeights struct {
	CriticalVulnWeight      float64 `json:"critical_vuln_weight"`
	HighVulnWeight          float64 `json:"high_vuln_weight"`
	MediumVulnWeight        float64 `json:"medium_vuln_weight"`
	LowVulnWeight           float64 `json:"low_vuln_weight"`
	DirectVulnMultiplier    float64 `json:"direct_vuln_multiplier"`
	UnfixedVulnMultiplier   float64 `json:"unfixed_vuln_multiplier"`
	DeniedLicenseWeight     float64 `json:"denied_license_weight"`
	RestrictedLicenseWeight float64 `json:"restricted_license_weight"`
	UnknownLicenseWeight    float64 `json:"unknown_license_weight"`
	MissingMetadataWeight   float64 `json:"missing_metadata_weight"`
	MaxScore                float64 `json:"max_score"`
}

type SecurityPolicy struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name"`
	Version            string      `json:"version"`
	AllowedLicenses    []string    `json:"allowed_licenses"`
	ReviewLicenses     []string    `json:"review_licenses"`
	RestrictedLicenses []string    `json:"restricted_licenses"`
	DeniedLicenses     []string    `json:"denied_licenses"`
	RiskWeights        RiskWeights `json:"risk_weights"`
	Notes              string      `json:"notes"`
	UpdatedAt          time.Time   `json:"updated_at"`
}

type DashboardStats struct {
	TotalProjects       int            `json:"total_projects"`
	TotalCompletedScans int            `json:"total_completed_scans"`
	TotalDependencies   int            `json:"total_dependencies"`
	CriticalVulns       int            `json:"critical_vulnerabilities"`
	HighVulns           int            `json:"high_vulnerabilities"`
	MediumVulns         int            `json:"medium_vulnerabilities"`
	LowVulns            int            `json:"low_vulnerabilities"`
	UnknownVulns        int            `json:"unknown_vulnerabilities"`
	LicenseViolations   int            `json:"license_violations"`
	ProjectsAttention   []Project      `json:"projects_requiring_attention"`
	RecentScans         []Scan         `json:"recent_scans"`
	Trend               []TrendPoint   `json:"vulnerability_trend"`
	Ecosystems          map[string]int `json:"ecosystem_distribution"`
}

type TrendPoint struct {
	ScanID   string  `json:"scan_id"`
	Project  string  `json:"project_name"`
	Date     string  `json:"date"`
	Critical int     `json:"critical"`
	High     int     `json:"high"`
	Medium   int     `json:"medium"`
	Low      int     `json:"low"`
	Risk     float64 `json:"risk_score"`
}
