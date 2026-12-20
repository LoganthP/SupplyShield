package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supplyshield/backend/internal/config"
	"github.com/supplyshield/backend/internal/jobs"
	"github.com/supplyshield/backend/internal/models"
	"github.com/supplyshield/backend/internal/scanner"
	"github.com/supplyshield/backend/internal/storage"
)

type Server struct {
	pool    *pgxpool.Pool
	cfg     *config.Config
	store   *storage.Store
	queue   *jobs.Queue
	logger  *slog.Logger
	router  *chi.Mux
	uploads zipUploads
}

func NewServer(pool *pgxpool.Pool, cfg *config.Config, store *storage.Store, logger *slog.Logger) *Server {
	s := &Server{
		pool:   pool,
		cfg:    cfg,
		store:  store,
		queue:  jobs.NewQueue(pool, "api-enqueuer", cfg.WorkerLease),
		logger: logger,
	}
	s.router = s.buildRouter()
	return s
}

func (s *Server) Router() http.Handler {
	return s.router
}

func (s *Server) buildRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(SecurityHeaders)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   s.cfg.CORSAllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Request-ID", "X-Upload-ID"},
		ExposedHeaders:   []string{"Content-Disposition"},
		AllowCredentials: false,
		MaxAge:           300,
	}))
	r.Use(NewRateLimiter(s.cfg.RateLimitPerMinute).Middleware)
	r.Use(OperatorAccessWithOrigins(s.cfg.CORSAllowedOrigins))

	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)
	r.Route("/api", func(r chi.Router) {
		r.Get("/health", s.handleHealth)
		r.Get("/openapi.json", s.handleOpenAPI)
		r.Get("/dashboard", s.handleDashboard)

		r.Get("/projects", s.handleListProjects)
		r.Post("/projects", s.handleCreateProject)
		r.Get("/projects/{id}", s.handleGetProject)
		r.Delete("/projects/{id}", s.handleDeleteProject)
		r.Get("/projects/{id}/history", s.handleProjectHistory)
		r.Get("/projects/{id}/compare", s.handleCompareScans)

		r.Get("/scans", s.handleListScans)
		r.Get("/uploads/limits", s.uploadLimits)
		r.Post("/uploads/zip", s.uploadZipPart)
		r.Post("/scans", s.handleCreateScan)
		r.Get("/scans/{id}", s.handleGetScan)
		r.Post("/scans/{id}/cancel", s.handleCancelScan)
		r.Post("/scans/{id}/retry", s.handleRetryScan)
		r.Post("/scans/{id}/retry-licenses", s.handleRetryLicenseStage)
		r.Get("/scans/{id}/events", s.handleScanEvents)
		r.Get("/scans/{id}/ecosystems", s.handleScanEcosystems)
		r.Get("/scans/{id}/vulnerabilities", s.handleScanVulnerabilities)
		r.Get("/scans/{id}/dependencies", s.handleScanDependencies)
		r.Get("/scans/{id}/licenses", s.handleScanLicenses)
		r.Get("/scans/{id}/sbom", s.handleScanSBOM)
		r.Get("/scans/{id}/sbom/download", s.handleDownloadSBOM)
		r.Get("/scans/{id}/reports", s.handleScanReports)
		r.Get("/scans/{id}/reports/{format}", s.handleDownloadReportByScan)

		r.Get("/vulnerabilities", s.handleListVulnerabilities)
		r.Get("/vulnerabilities/{id}", s.handleGetVulnerability)
		r.Patch("/findings/{id}/triage", s.handleTriageFinding)

		r.Get("/dependencies", s.handleListAllDependencies)
		r.Get("/licenses", s.handleListAllLicenses)
		r.Get("/sboms", s.handleListAllSBOMs)
		r.Get("/reports", s.handleListAllReports)
		r.Get("/reports/{id}", s.handleDownloadReportByID)

		r.Get("/policies", s.handleGetPolicy)
		r.Put("/policies", s.handleUpdatePolicy)

		r.Get("/audit-logs", s.handleAuditLogs)
	})

	return r
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"service":   "supplyshield-api",
		"scan_mode": s.cfg.ScanMode,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	dbOK := s.pool.Ping(r.Context()) == nil
	storageErr := s.store.CheckReady(r.Context())
	storageOK := storageErr == nil

	status := http.StatusOK
	state := "ready"
	if !dbOK || !storageOK {
		status = http.StatusServiceUnavailable
		state = "not_ready"
	}
	writeJSON(w, status, map[string]any{
		"status":          state,
		"service":         "supplyshield-api",
		"database":        dbOK,
		"storage":         storageOK,
		"storage_backend": s.store.BackendName(),
		"scan_mode":       s.cfg.ScanMode,
		"embedded_worker": s.cfg.EmbeddedWorker,
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbOK := false
	err := s.pool.Ping(r.Context())
	if err == nil {
		dbOK = true
	}
	storageOK := s.store.CheckReady(r.Context()) == nil
	var workerHeartbeat *time.Time
	_ = s.pool.QueryRow(r.Context(), `SELECT MAX(heartbeat_at) FROM scan_jobs WHERE status = 'running'`).Scan(&workerHeartbeat)
	var queuedJobs int
	_ = s.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM scan_jobs WHERE status = 'queued'`).Scan(&queuedJobs)

	status := http.StatusOK
	state := "healthy"
	if !dbOK || !storageOK {
		status = http.StatusServiceUnavailable
		state = "degraded"
	}
	writeJSON(w, status, map[string]any{
		"status":                state,
		"service":               "supplyshield-api",
		"database":              dbOK,
		"storage":               storageOK,
		"storage_backend":       s.store.BackendName(),
		"scan_mode":             s.cfg.ScanMode,
		"embedded_worker":       s.cfg.EmbeddedWorker,
		"queued_jobs":           queuedJobs,
		"last_worker_heartbeat": workerHeartbeat,
		"timestamp":             time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	stats := models.DashboardStats{
		ProjectsAttention: []models.Project{},
		RecentScans:       []models.Scan{},
		Trend:             []models.TrendPoint{},
		Ecosystems:        map[string]int{},
	}

	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects WHERE archived_at IS NULL`).Scan(&stats.TotalProjects)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM scans WHERE status IN ('completed', 'completed_with_warnings')`).Scan(&stats.TotalCompletedScans)

	// Aggregate across the latest completed scan per project for accurate non-duplicated totals
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (s.project_id) s.summary
		FROM scans s
		WHERE s.project_id IN (SELECT id FROM projects WHERE archived_at IS NULL) AND s.status IN ('completed', 'completed_with_warnings')
		ORDER BY s.project_id, s.completed_at DESC NULLS LAST, s.created_at DESC
	`)
	if err == nil {
		for rows.Next() {
			var raw []byte
			if rows.Scan(&raw) == nil {
				var sum models.ScanSummary
				if json.Unmarshal(raw, &sum) == nil {
					stats.TotalDependencies += sum.TotalComponents
					stats.CriticalVulns += sum.CriticalVulns
					stats.HighVulns += sum.HighVulns
					stats.MediumVulns += sum.MediumVulns
					stats.LowVulns += sum.LowVulns
					stats.UnknownVulns += sum.UnknownVulns
					stats.LicenseViolations += sum.LicenseDenied + sum.LicenseRestricted
					for eco, cnt := range sum.EcosystemBreakdown {
						stats.Ecosystems[eco] += cnt
					}
				}
			}
		}
		rows.Close()
	}

	// Recent scans
	stats.RecentScans = s.queryScans(ctx, `
		SELECT s.id, s.project_id, p.name, s.status, s.source_type, s.source_ref, s.commit_sha, s.options,
		       s.scanner_versions, s.summary, s.risk_score, s.risk_grade, s.risk_breakdown, s.policy_version,
		       s.warnings, s.error_message, s.cancel_requested, s.stage_progress, s.last_heartbeat_at, s.parent_scan_id, s.retry_scope,
		       s.started_at, s.completed_at, s.duration_ms,
		       s.created_at, s.updated_at
		FROM scans s
		JOIN projects p ON p.id = s.project_id
		ORDER BY s.created_at DESC
		LIMIT 10
	`)

	// Projects requiring attention (highest risk or critical/high vulns)
	projects := s.queryProjects(ctx, "")
	for _, p := range projects {
		if p.LatestRisk != nil && *p.LatestRisk > 0 {
			stats.ProjectsAttention = append(stats.ProjectsAttention, p)
		} else if p.VulnSummary != nil && (p.VulnSummary.CriticalVulns > 0 || p.VulnSummary.HighVulns > 0 || p.VulnSummary.LicenseDenied > 0) {
			stats.ProjectsAttention = append(stats.ProjectsAttention, p)
		}
	}
	if len(stats.ProjectsAttention) > 6 {
		stats.ProjectsAttention = stats.ProjectsAttention[:6]
	}

	// Trend across last 12 completed scans
	tRows, err := s.pool.Query(ctx, `
		SELECT s.id, p.name, COALESCE(s.completed_at, s.created_at), s.summary, s.risk_score
		FROM scans s
		JOIN projects p ON p.id = s.project_id
		WHERE s.project_id IN (SELECT id FROM projects WHERE archived_at IS NULL) AND s.status IN ('completed', 'completed_with_warnings')
		AND s.risk_score IS NOT NULL ORDER BY COALESCE(s.completed_at, s.created_at) DESC
		LIMIT 20
	`)
	if err == nil {
		for tRows.Next() {
			var tp models.TrendPoint
			var dt time.Time
			var raw []byte
			if tRows.Scan(&tp.ScanID, &tp.Project, &dt, &raw, &tp.Risk) == nil {
				tp.Date = dt.UTC().Format(time.RFC3339)
				var sum models.ScanSummary
				if json.Unmarshal(raw, &sum) == nil {
					tp.Critical = sum.CriticalVulns
					tp.High = sum.HighVulns
					tp.Medium = sum.MediumVulns
					tp.Low = sum.LowVulns
				}
				stats.Trend = append(stats.Trend, tp)
			}
		}
		tRows.Close()
		for i, j := 0, len(stats.Trend)-1; i < j; i, j = i+1, j-1 {
			stats.Trend[i], stats.Trend[j] = stats.Trend[j], stats.Trend[i]
		}
	}

	if stats.RecentScans == nil || projects == nil || err != nil {
		writeError(w, 503, "Portfolio unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	projects := s.queryProjects(r.Context(), "")
	if projects == nil {
		writeError(w, 503, "Project inventory unavailable.")
		return
	}
	writeJSON(w, 200, map[string]any{"projects": projects})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string `json:"name"`
		Description   string `json:"description"`
		SourceType    string `json:"source_type"`
		RepositoryURL string `json:"repository_url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload.")
		return
	}
	if body.SourceType == "" {
		if body.RepositoryURL != "" {
			body.SourceType = "github"
		} else {
			body.SourceType = "zip"
		}
	}
	if body.SourceType != "github" && body.SourceType != "zip" && body.SourceType != "sbom" {
		writeError(w, http.StatusBadRequest, "source_type must be github, zip, or sbom.")
		return
	}

	var owner, repoName, provider, normURL *string
	if body.SourceType == "github" && body.RepositoryURL != "" {
		ref, err := scanner.ParseGitHubURL(body.RepositoryURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		owner = &ref.Owner
		repoName = &ref.Repo
		prov := "github"
		provider = &prov
		normURL = &ref.NormalizedURL
		if strings.TrimSpace(body.Name) == "" {
			body.Name = ref.Owner + "/" + ref.Repo
		}
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Project name is required.")
		return
	}

	var p models.Project
	err := s.pool.QueryRow(r.Context(), `
		INSERT INTO projects (name, description, source_type, repository_url, owner, repo_name, provider)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, name, description, source_type, repository_url, owner, repo_name, provider, default_branch, created_at, updated_at
	`, name, strings.TrimSpace(body.Description), body.SourceType, normURL, owner, repoName, provider).Scan(
		&p.ID, &p.Name, &p.Description, &p.SourceType, &p.RepositoryURL, &p.Owner, &p.RepoName, &p.Provider, &p.DefaultBranch, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
			writeError(w, http.StatusConflict, "A project with this repository URL already exists.")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to create project.")
		return
	}
	s.audit(r, "project.created", "project", p.ID, map[string]any{"name": p.Name, "source_type": p.SourceType})
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid project ID.")
		return
	}
	projects := s.queryProjects(r.Context(), id)
	if projects == nil {
		writeError(w, 503, "Projects unavailable.")
		return
	}
	if len(projects) == 0 {
		writeError(w, http.StatusNotFound, "Project not found.")
		return
	}
	writeJSON(w, http.StatusOK, projects[0])
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid project ID.")
		return
	}
	tag, err := s.pool.Exec(r.Context(), `UPDATE projects SET archived_at=NOW() WHERE id=$1 AND archived_at IS NULL`, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to archive project.")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "Project not found.")
		return
	}
	s.audit(r, "project.archived", "project", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"archived": true, "deleted": true, "id": id})
}

func (s *Server) handleProjectHistory(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid project ID.")
		return
	}
	scans := s.queryScans(r.Context(), `
		SELECT s.id, s.project_id, p.name, s.status, s.source_type, s.source_ref, s.commit_sha, s.options,
		       s.scanner_versions, s.summary, s.risk_score, s.risk_grade, s.risk_breakdown, s.policy_version,
		       s.warnings, s.error_message, s.cancel_requested, s.stage_progress, s.last_heartbeat_at, s.parent_scan_id, s.retry_scope,
		       s.started_at, s.completed_at, s.duration_ms,
		       s.created_at, s.updated_at
		FROM scans s JOIN projects p ON p.id = s.project_id
		WHERE s.project_id = $1
		ORDER BY s.created_at DESC
	`, id)
	if scans == nil {
		writeError(w, 503, "Scan history unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

func (s *Server) handleCompareScans(w http.ResponseWriter, r *http.Request) {
	projectID := chi.URLParam(r, "id")
	baseID := r.URL.Query().Get("base")
	targetID := r.URL.Query().Get("target")
	if _, err := uuid.Parse(projectID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid project ID.")
		return
	}
	if _, err := uuid.Parse(baseID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid base scan ID.")
		return
	}
	if _, err := uuid.Parse(targetID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid target scan ID.")
		return
	}

	ctx := r.Context()
	var matching int
	if s.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE project_id=$1 AND id IN ($2,$3) AND status IN ('completed','completed_with_warnings')`, projectID, baseID, targetID).Scan(&matching) != nil || matching != 2 {
		writeError(w, 400, "Choose two completed scans in this project.")
		return
	}
	// Vulnerability diff
	loadVulns := func(scanID string) map[string]models.VulnerabilityFinding {
		out := map[string]models.VulnerabilityFinding{}
		rows, err := s.pool.Query(ctx, `
			SELECT vo.fingerprint, v.primary_id, v.title, vo.severity, vo.package_name, vo.installed_version, vo.ecosystem, vo.fixed_version
			FROM vulnerability_occurrences vo
			CROSS JOIN LATERAL jsonb_populate_record(NULL::vulnerabilities,vo.advisory) v
			WHERE vo.scan_id = $1 AND vo.project_id = $2
		`, scanID, projectID)
		if err == nil {
			for rows.Next() {
				var f models.VulnerabilityFinding
				if rows.Scan(&f.Fingerprint, &f.PrimaryID, &f.Title, &f.Severity, &f.PackageName, &f.InstalledVersion, &f.Ecosystem, &f.FixedVersion) == nil {
					out[f.Fingerprint] = f
				}
			}
			rows.Close()
		}
		return out
	}

	baseVulns := loadVulns(baseID)
	targetVulns := loadVulns(targetID)

	introduced := []models.VulnerabilityFinding{}
	resolved := []models.VulnerabilityFinding{}
	for fp, f := range targetVulns {
		if _, ok := baseVulns[fp]; !ok {
			introduced = append(introduced, f)
		}
	}
	for fp, f := range baseVulns {
		if _, ok := targetVulns[fp]; !ok {
			resolved = append(resolved, f)
		}
	}

	// Dependency diff
	loadComps := func(scanID string) map[string]string {
		out := map[string]string{}
		rows, err := s.pool.Query(ctx, `SELECT ecosystem || ':' || name, version FROM components WHERE scan_id = $1`, scanID)
		if err == nil {
			for rows.Next() {
				var k, v string
				if rows.Scan(&k, &v) == nil {
					out[k] = v
				}
			}
			rows.Close()
		}
		return out
	}
	baseComps := loadComps(baseID)
	targetComps := loadComps(targetID)

	addedDeps := []map[string]string{}
	removedDeps := []map[string]string{}
	changedDeps := []map[string]string{}

	for k, nv := range targetComps {
		if ov, ok := baseComps[k]; !ok {
			addedDeps = append(addedDeps, map[string]string{"package": k, "version": nv})
		} else if ov != nv {
			changedDeps = append(changedDeps, map[string]string{"package": k, "from_version": ov, "to_version": nv})
		}
	}
	for k, ov := range baseComps {
		if _, ok := targetComps[k]; !ok {
			removedDeps = append(removedDeps, map[string]string{"package": k, "version": ov})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":                 projectID,
		"base_scan_id":               baseID,
		"target_scan_id":             targetID,
		"introduced_vulnerabilities": introduced,
		"resolved_vulnerabilities":   resolved,
		"added_dependencies":         addedDeps,
		"removed_dependencies":       removedDeps,
		"changed_dependencies":       changedDeps,
	})
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	contentType := r.Header.Get("Content-Type")

	var sourceType, projectID, projectName, description, repoURL string
	opts := models.DefaultScanOptions()
	var uploadedFile io.ReadCloser
	var uploadSize int64
	var origFilename string

	if strings.HasPrefix(contentType, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, max(s.cfg.MaxUploadBytes, s.cfg.MaxZipBytes)+(2<<20))
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, 413, fmt.Sprintf("Upload exceeds the ZIP limit of %d MiB or the SBOM limit of %d MiB.", s.cfg.MaxZipBytes>>20, s.cfg.MaxUploadBytes>>20))
			} else {
				writeError(w, 400, "Invalid multipart upload.")
			}
			return
		}
		sourceType = strings.TrimSpace(r.FormValue("source_type"))
		projectID = strings.TrimSpace(r.FormValue("project_id"))
		projectName = strings.TrimSpace(r.FormValue("project_name"))
		description = strings.TrimSpace(r.FormValue("description"))
		repoURL = strings.TrimSpace(r.FormValue("repository_url"))
		if rawOpts := r.FormValue("options"); rawOpts != "" {
			_ = json.Unmarshal([]byte(rawOpts), &opts)
		}
		if id := r.PostFormValue("upload_id"); id != "" {
			if sourceType != "zip" || len(r.MultipartForm.File) > 0 {
				writeError(w, 400, "Invalid staged upload.")
				return
			}
			file, size, err := s.uploads.take(id)
			if err != nil {
				writeError(w, 409, err.Error())
				return
			}
			defer os.Remove(file.Name())
			uploadedFile = file
			uploadSize = size
			origFilename = filepath.Base(r.PostFormValue("filename"))
			if origFilename == "." {
				origFilename = "archive.zip"
			}
		} else {
			f, fh, err := r.FormFile("file")
			if err != nil {
				if sourceType != "github" {
					writeError(w, http.StatusBadRequest, "Please upload a ZIP archive or SBOM JSON file.")
					return
				}
			} else {
				uploadedFile = f
				uploadSize = fh.Size
				origFilename = filepath.Base(fh.Filename)
			}
		}
	} else {
		var req struct {
			ProjectID     string              `json:"project_id"`
			ProjectName   string              `json:"project_name"`
			Description   string              `json:"description"`
			SourceType    string              `json:"source_type"`
			RepositoryURL string              `json:"repository_url"`
			Options       *models.ScanOptions `json:"options"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
			return
		}
		sourceType = strings.TrimSpace(req.SourceType)
		projectID = strings.TrimSpace(req.ProjectID)
		projectName = strings.TrimSpace(req.ProjectName)
		description = strings.TrimSpace(req.Description)
		repoURL = strings.TrimSpace(req.RepositoryURL)
		if req.Options != nil {
			opts = *req.Options
		}
	}
	if uploadedFile != nil {
		defer uploadedFile.Close()
	}

	if sourceType == "" {
		if repoURL != "" {
			sourceType = "github"
		} else {
			sourceType = "zip"
		}
	}

	var ghRef *scanner.GitHubRepoRef
	if sourceType == "github" {
		ref, err := scanner.ParseGitHubURL(repoURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ghRef = ref
		if projectName == "" {
			projectName = ref.Owner + "/" + ref.Repo
		}
	} else if sourceType != "zip" && sourceType != "sbom" {
		writeError(w, http.StatusBadRequest, "source_type must be github, zip, or sbom.")
		return
	}

	scanID := uuid.New().String()
	var artifactRel, fileHash string
	var fileSize int64

	if sourceType == "zip" || sourceType == "sbom" {
		if uploadedFile == nil {
			writeError(w, http.StatusBadRequest, "An uploaded file is required for ZIP or SBOM scans.")
			return
		}
		limit := s.cfg.MaxUploadBytes
		if sourceType == "zip" {
			limit = s.cfg.MaxZipBytes
		}
		if uploadSize > limit {
			writeError(w, 413, fmt.Sprintf("%s exceeds the %d MiB upload limit.", strings.ToUpper(sourceType), limit>>20))
			return
		}
		var err error
		if sourceType == "zip" {
			var header [4]byte
			if _, err := io.ReadFull(uploadedFile, header[:]); err != nil || !scanner.IsZipMagic(header[:]) {
				writeError(w, 400, "File content does not match a valid ZIP archive signature.")
				return
			}
			rel := fmt.Sprintf("uploads/%s/archive.zip", scanID)
			artifactRel, fileHash, fileSize, err = s.store.SaveArtifactStream(rel, io.MultiReader(bytes.NewReader(header[:]), uploadedFile), limit)
			if err != nil || fileSize != uploadSize {
				writeError(w, 500, "Failed to store complete ZIP archive.")
				return
			}
		} else {
			data, err := io.ReadAll(io.LimitReader(uploadedFile, limit+1))
			if err != nil || int64(len(data)) != uploadSize {
				writeError(w, 400, "Failed to read complete SBOM file.")
				return
			}
			if _, err := scanner.DetectAndValidateSBOM(data); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			rel := fmt.Sprintf("uploads/%s/input-sbom.json", scanID)
			artifactRel, fileHash, fileSize, err = s.store.SaveArtifact(rel, data)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to store uploaded SBOM.")
				return
			}
		}

		if projectName == "" {
			projectName = strings.TrimSuffix(origFilename, filepath.Ext(origFilename))
			if projectName == "" {
				projectName = "Uploaded Project"
			}
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Database error.")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Resolve or create project
	if projectID != "" {
		if _, err := uuid.Parse(projectID); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid project ID.")
			return
		}
		var exists bool
		_ = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND source_type=$2 AND ($2!='github' OR LOWER(repository_url)=LOWER($3)))`, projectID, sourceType, strings.TrimSuffix(strings.TrimSuffix(repoURL, "/"), ".git")).Scan(&exists)
		if !exists {
			writeError(w, http.StatusNotFound, "Project not found.")
			return
		}
	} else if ghRef != nil {
		err = tx.QueryRow(ctx, `SELECT id FROM projects WHERE LOWER(repository_url) = LOWER($1)`, ghRef.NormalizedURL).Scan(&projectID)
		if err == pgx.ErrNoRows {
			err = tx.QueryRow(ctx, `
				INSERT INTO projects (name, description, source_type, repository_url, owner, repo_name, provider)
				VALUES ($1, $2, 'github', $3, $4, $5, 'github')
				RETURNING id
			`, projectName, description, ghRef.NormalizedURL, ghRef.Owner, ghRef.Repo).Scan(&projectID)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to register GitHub project.")
			return
		}
	} else {
		err = tx.QueryRow(ctx, `
			INSERT INTO projects (name, description, source_type)
			VALUES ($1, $2, $3)
			RETURNING id
		`, projectName, description, sourceType).Scan(&projectID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to create project.")
			return
		}
	}

	if _, e := tx.Exec(ctx, `SELECT id FROM projects WHERE id=$1 FOR UPDATE`, projectID); e != nil {
		writeError(w, 500, "Cannot lock project.")
		return
	}
	var busy bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=$1 AND status NOT IN ('completed','completed_with_warnings','failed','cancelled'))`, projectID).Scan(&busy); e != nil || busy {
		writeError(w, 409, "A scan is already running for this project.")
		return
	}
	optsJSON, _ := json.Marshal(opts)
	var srcRef *string
	if ghRef != nil {
		srcRef = &ghRef.NormalizedURL
	} else if origFilename != "" {
		srcRef = &origFilename
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO scans (id, project_id, status, source_type, source_ref, options)
		VALUES ($1, $2, 'queued', $3, $4, $5::jsonb)
	`, scanID, projectID, sourceType, srcRef, string(optsJSON))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to create scan record.")
		return
	}

	var repoPtr, artPtr, origPtr *string
	if ghRef != nil {
		repoPtr = &ghRef.NormalizedURL
	}
	if artifactRel != "" {
		artPtr = &artifactRel
	}
	if origFilename != "" {
		origPtr = &origFilename
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO scan_sources (scan_id, source_type, original_filename, repository_url, artifact_path, sha256_hash, size_bytes)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, scanID, sourceType, origPtr, repoPtr, artPtr, fileHash, fileSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save scan source.")
		return
	}

	_, _ = tx.Exec(ctx, `
		INSERT INTO scan_events (scan_id, stage, level, message)
		VALUES ($1, 'queued', 'info', 'Scan queued for background execution')
	`, scanID)

	if err := s.queue.Enqueue(ctx, tx, scanID, s.cfg.MaxScanRetries); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to enqueue scan job.")
		return
	}

	_, _ = tx.Exec(ctx, `UPDATE projects SET archived_at=NULL,updated_at = NOW() WHERE id = $1`, projectID)

	if err := tx.Commit(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to commit scan.")
		return
	}

	s.audit(r, "scan.created", "scan", scanID, map[string]any{"project_id": projectID, "source_type": sourceType})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id":          scanID,
		"project_id":  projectID,
		"status":      "queued",
		"source_type": sourceType,
	})
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	scans := s.queryScans(r.Context(), `
		SELECT s.id, s.project_id, p.name, s.status, s.source_type, s.source_ref, s.commit_sha, s.options,
		       s.scanner_versions, s.summary, s.risk_score, s.risk_grade, s.risk_breakdown, s.policy_version,
		       s.warnings, s.error_message, s.cancel_requested, s.stage_progress, s.last_heartbeat_at, s.parent_scan_id, s.retry_scope,
		       s.started_at, s.completed_at, s.duration_ms,
		       s.created_at, s.updated_at
		FROM scans s JOIN projects p ON p.id = s.project_id
		ORDER BY s.created_at DESC
	`)
	if scans == nil {
		writeError(w, 503, "Scan history unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	scans := s.queryScans(r.Context(), `
		SELECT s.id, s.project_id, p.name, s.status, s.source_type, s.source_ref, s.commit_sha, s.options,
		       s.scanner_versions, s.summary, s.risk_score, s.risk_grade, s.risk_breakdown, s.policy_version,
		       s.warnings, s.error_message, s.cancel_requested, s.stage_progress, s.last_heartbeat_at, s.parent_scan_id, s.retry_scope,
		       s.started_at, s.completed_at, s.duration_ms,
		       s.created_at, s.updated_at
		FROM scans s JOIN projects p ON p.id = s.project_id
		WHERE s.id = $1
	`, id)
	if scans == nil {
		writeError(w, 503, "Scan history unavailable.")
		return
	}
	if len(scans) == 0 {
		writeError(w, http.StatusNotFound, "Scan not found.")
		return
	}
	writeJSON(w, http.StatusOK, scans[0])
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	tag, err := s.pool.Exec(r.Context(), `
		UPDATE scans
		SET cancel_requested = TRUE,
			completed_at=CASE WHEN status='queued' THEN NOW() ELSE completed_at END, status = CASE WHEN status = 'queued' THEN 'cancelled' ELSE status END,
			updated_at = NOW()
		WHERE id = $1 AND status NOT IN ('completed', 'completed_with_warnings', 'failed', 'cancelled')
	`, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to request cancellation.")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, http.StatusConflict, "Scan is already in a terminal state.")
		return
	}
	_, _ = s.pool.Exec(r.Context(), `
		UPDATE scan_jobs SET status = 'cancelled', updated_at = NOW()
		WHERE scan_id = $1 AND status = 'queued'
	`, id)
	_, _ = s.pool.Exec(r.Context(), `
		INSERT INTO scan_events (scan_id, stage, level, message)
		VALUES ($1, 'cancelled', 'warn', 'Cancellation requested by user.')
	`, id)
	s.audit(r, "scan.cancelled", "scan", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "cancel_requested": true})
}

func (s *Server) handleRetryScan(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Database error.")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var running bool
	if _, e := tx.Exec(r.Context(), `SELECT id FROM projects WHERE id=(SELECT project_id FROM scans WHERE id=$1) FOR UPDATE`, id); e != nil {
		writeError(w, 500, "Could not load project.")
		return
	}
	if e := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=(SELECT project_id FROM scans WHERE id=$1) AND status NOT IN ('completed','completed_with_warnings','failed','cancelled'))`, id).Scan(&running); e != nil || running {
		writeError(w, 409, "Another scan is already running.")
		return
	}
	previous := id
	id = uuid.NewString()
	tag, err := tx.Exec(r.Context(), `
 INSERT INTO scans(id,project_id,status,source_type,source_ref,options)
 SELECT $2,project_id,'queued',source_type,source_ref,options FROM scans
 WHERE id=$1 AND status IN ('failed','cancelled','completed_with_warnings','completed')`, previous, id)
	if err != nil || tag.RowsAffected() != 1 {
		writeError(w, 409, "Only finished scans can be repeated.")
		return
	}
	tag, err = tx.Exec(r.Context(), `
 INSERT INTO scan_sources(scan_id,source_type,original_filename,repository_url,artifact_path,sha256_hash,size_bytes,metadata)
 SELECT $2,source_type,original_filename,repository_url,artifact_path,sha256_hash,size_bytes,metadata FROM scan_sources WHERE scan_id=$1`, previous, id)
	if err != nil || tag.RowsAffected() != 1 {
		writeError(w, 409, "Scan source unavailable.")
		return
	}
	if err := s.queue.Enqueue(r.Context(), tx, id, s.cfg.MaxScanRetries); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to enqueue retry job.")
		return
	}
	_, _ = tx.Exec(r.Context(), `
		INSERT INTO scan_events (scan_id, stage, level, message)
		VALUES ($1, 'queued', 'info', 'Scan re-queued for retry.')
	`, id)
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "Database commit failed.")
		return
	}
	s.audit(r, "scan.retried", "scan", id, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

func (s *Server) handleRetryLicenseStage(w http.ResponseWriter, r *http.Request) {
	prevID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(prevID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Database error.")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	var projectID, sourceType, status string
	if err := tx.QueryRow(r.Context(), `SELECT project_id, source_type, status FROM scans WHERE id=$1`, prevID).Scan(&projectID, &sourceType, &status); err != nil {
		writeError(w, http.StatusNotFound, "Scan not found.")
		return
	}
	if sourceType == "sbom" {
		writeError(w, http.StatusConflict, "License file inspection is not applicable to SBOM-only imports.")
		return
	}
	if status != "completed_with_warnings" && status != "completed" {
		writeError(w, http.StatusConflict, "License-only retry requires a completed parent scan with preserved SBOM and vulnerability evidence.")
		return
	}
	if _, err := tx.Exec(r.Context(), `SELECT id FROM projects WHERE id=$1 FOR UPDATE`, projectID); err != nil {
		writeError(w, 500, "Could not lock project.")
		return
	}
	var running bool
	if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=$1 AND status NOT IN ('completed','completed_with_warnings','failed','cancelled'))`, projectID).Scan(&running); err != nil || running {
		writeError(w, 409, "Another scan is already running for this project.")
		return
	}

	newID := uuid.NewString()
	_, err = tx.Exec(r.Context(), `
		INSERT INTO scans (id, project_id, status, source_type, source_ref, commit_sha, options, parent_scan_id, retry_scope)
		SELECT $2, project_id, 'queued', source_type, source_ref, commit_sha,
		       jsonb_set(COALESCE(options, '{}'::jsonb), '{license_analysis}', 'true'::jsonb),
		       $1, 'licenses_only'
		FROM scans WHERE id = $1
	`, prevID, newID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to create license retry scan.")
		return
	}
	tag, err := tx.Exec(r.Context(), `
		INSERT INTO scan_sources(scan_id,source_type,original_filename,repository_url,branch,commit_sha,artifact_path,sha256_hash,size_bytes,metadata)
		SELECT $2,source_type,original_filename,repository_url,branch,commit_sha,artifact_path,sha256_hash,size_bytes,metadata
		FROM scan_sources WHERE scan_id=$1
	`, prevID, newID)
	if err != nil || tag.RowsAffected() != 1 {
		writeError(w, http.StatusConflict, "Parent scan source artifact is unavailable.")
		return
	}
	if err := s.queue.Enqueue(r.Context(), tx, newID, s.cfg.MaxScanRetries); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to enqueue license retry job.")
		return
	}
	_, _ = tx.Exec(r.Context(), `
		INSERT INTO scan_events (scan_id, stage, level, message, details)
		VALUES ($1, 'queued', 'info', 'License-only retry queued (reusing preserved SBOM and vulnerability evidence from parent scan).', jsonb_build_object('parent_scan_id', $2::text, 'retry_scope', 'licenses_only'))
	`, newID, prevID)
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "Database commit failed.")
		return
	}
	s.audit(r, "scan.retry_licenses", "scan", newID, map[string]any{"parent_scan_id": prevID})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": newID, "parent_scan_id": prevID, "retry_scope": "licenses_only", "status": "queued"})
}

// handleScanEvents serves live Server-Sent Events (SSE) with JSON fallback when Accept excludes text/event-stream.
func (s *Server) handleScanEvents(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}

	if r.URL.Query().Get("stream") == "false" || !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		events := s.fetchScanEvents(r.Context(), id, 0)
		if events == nil {
			writeError(w, 503, "Scan events unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		events := s.fetchScanEvents(r.Context(), id, 0)
		if events == nil {
			writeError(w, 503, "Scan events unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var lastID int64
	if lid := r.URL.Query().Get("after"); lid != "" {
		lastID, _ = strconv.ParseInt(lid, 10, 64)
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	sendBatch := func() bool {
		events := s.fetchScanEvents(r.Context(), id, lastID)
		for _, ev := range events {
			lastID = ev.ID
			data, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "id: %d\nevent: scan_event\ndata: %s\n\n", ev.ID, string(data))
		}
		var status string
		err := s.pool.QueryRow(r.Context(), `SELECT status FROM scans WHERE id = $1`, id).Scan(&status)
		if err != nil {
			return true
		}
		stData, _ := json.Marshal(map[string]string{"status": status})
		_, _ = fmt.Fprintf(w, "event: status\ndata: %s\n\n", string(stData))
		flusher.Flush()
		return status == "completed" || status == "completed_with_warnings" || status == "failed" || status == "cancelled"
	}

	if sendBatch() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if sendBatch() {
				return
			}
		}
	}
}

func (s *Server) handleScanEcosystems(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, scan_id, name, package_manager, support_level, manifest_paths, lockfile_paths, COALESCE(notes,''), component_count
		FROM ecosystems WHERE scan_id = $1 ORDER BY name
	`, id)
	out := []models.EcosystemInfo{}
	if err == nil {
		for rows.Next() {
			var e models.EcosystemInfo
			var mRaw, lRaw []byte
			if rows.Scan(&e.ID, &e.ScanID, &e.Name, &e.PackageManager, &e.SupportLevel, &mRaw, &lRaw, &e.Notes, &e.ComponentCount) == nil {
				_ = json.Unmarshal(mRaw, &e.ManifestPaths)
				_ = json.Unmarshal(lRaw, &e.LockfilePaths)
				out = append(out, e)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ecosystems": out})
}

func (s *Server) handleScanVulnerabilities(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	s.queryVulnerabilitiesEndpoint(w, r, id)
}

func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	s.queryVulnerabilitiesEndpoint(w, r, r.URL.Query().Get("scan_id"))
}

func (s *Server) queryVulnerabilitiesEndpoint(w http.ResponseWriter, r *http.Request, scanID string) {
	q := r.URL.Query()
	var conds []string
	var args []any
	addArg := func(val any) string {
		args = append(args, val)
		return fmt.Sprintf("$%d", len(args))
	}

	if scanID != "" {
		if _, err := uuid.Parse(scanID); err != nil {
			writeError(w, 400, "Invalid scan ID.")
			return
		}
		conds = append(conds, "vo.scan_id = "+addArg(scanID))
	} else {
		// Default to latest completed scan per project to avoid showing duplicate historical copies
		conds = append(conds, `vo.scan_id IN (
			SELECT DISTINCT ON (project_id) id
			FROM scans
			WHERE project_id IN (SELECT id FROM projects WHERE archived_at IS NULL) AND status IN ('completed', 'completed_with_warnings')
			ORDER BY project_id, completed_at DESC NULLS LAST, created_at DESC
		)`)
	}
	if pid := q.Get("project_id"); pid != "" {
		if _, err := uuid.Parse(pid); err == nil {
			conds = append(conds, "vo.project_id = "+addArg(pid))
		}
	}
	if sev := strings.ToUpper(strings.TrimSpace(q.Get("severity"))); sev != "" && sev != "ALL" {
		conds = append(conds, "vo.severity = "+addArg(sev))
	}
	if eco := strings.TrimSpace(q.Get("ecosystem")); eco != "" && eco != "all" {
		conds = append(conds, "LOWER(vo.ecosystem) = LOWER("+addArg(eco)+")")
	}
	if direct := strings.ToLower(strings.TrimSpace(q.Get("direct"))); direct == "true" || direct == "direct" {
		conds = append(conds, "vo.is_direct = TRUE")
	} else if direct == "false" || direct == "transitive" {
		conds = append(conds, "vo.is_direct = FALSE AND EXISTS(SELECT 1 FROM components c WHERE c.id=vo.component_id AND c.depth>1)")
	}
	if fix := strings.ToLower(strings.TrimSpace(q.Get("fix_available"))); fix == "true" {
		conds = append(conds, "vo.fix_available = TRUE")
	} else if fix == "false" {
		conds = append(conds, "vo.fix_available = FALSE")
	}
	if search := strings.TrimSpace(q.Get("search")); search != "" {
		p := addArg("%" + search + "%")
		conds = append(conds, fmt.Sprintf("(v.primary_id ILIKE %s OR vo.package_name ILIKE %s OR v.title ILIKE %s)", p, p, p))
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize < 1 || pageSize > 200 {
		pageSize = 50
	}
	offset := (page - 1) * pageSize

	hasSearch := strings.TrimSpace(q.Get("search")) != ""

	var total int
	var countSQL string
	if hasSearch {
		countSQL = `
		SELECT COUNT(*)
		FROM vulnerability_occurrences vo
		CROSS JOIN LATERAL jsonb_populate_record(NULL::vulnerabilities,vo.advisory) v
		` + where
	} else {
		countSQL = `SELECT COUNT(*) FROM vulnerability_occurrences vo ` + where
	}
	if err := s.pool.QueryRow(r.Context(), countSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "Evidence unavailable. Please retry.")
		return
	}

	orderBy := "CASE vo.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, COALESCE(vo.cvss_score, 0) DESC, vo.package_name ASC"
	switch q.Get("sort") {
	case "package":
		orderBy = "vo.package_name ASC, vo.installed_version ASC"
	case "cvss":
		orderBy = "COALESCE(vo.cvss_score, 0) DESC, vo.package_name ASC"
	case "newest":
		orderBy = "vo.created_at DESC"
	}

	limitSQL := fmt.Sprintf(" LIMIT %s OFFSET %s", addArg(pageSize), addArg(offset))
	var listSQL string
	if hasSearch {
		listSQL = `
		SELECT vo.id, vo.scan_id, vo.project_id, p.name, v.primary_id, v.aliases, v.title, v.description,
		       vo.severity, vo.cvss_score, v.cvss_vector, v.cvss_source, v.published_at, v.modified_at,
		       v.references_json, vo.package_name, vo.installed_version, vo.ecosystem, vo.purl,
		       vo.manifest_path, vo.is_direct, vo.dependency_path, vo.affected_range, vo.fixed_version,
		       vo.fix_available, vo.scanner_name, vo.scanner_version, vo.evidence, vo.remediation,
		       vo.fingerprint, COALESCE(td.status, 'open'), COALESCE(td.reason, ''), td.updated_at, vo.created_at
		FROM vulnerability_occurrences vo
		CROSS JOIN LATERAL jsonb_populate_record(NULL::vulnerabilities,vo.advisory) v
		JOIN projects p ON p.id = vo.project_id
		LEFT JOIN triage_decisions td ON td.occurrence_id = vo.id
		` + where + ` ORDER BY ` + orderBy + `, vo.id` + limitSQL
	} else {
		// Paginate occurrence rows BEFORE hydrating JSONB advisory payload (avoids decoding hundreds of advisories per request)
		listSQL = `
		WITH paged AS (
			SELECT vo.*
			FROM vulnerability_occurrences vo
			` + where + `
			ORDER BY ` + orderBy + `, vo.id` + limitSQL + `
		)
		SELECT vo.id, vo.scan_id, vo.project_id, p.name,
		       COALESCE(vo.advisory->>'primary_id', ''),
		       COALESCE(vo.advisory->'aliases', '[]'::jsonb),
		       COALESCE(vo.advisory->>'title', ''),
		       COALESCE(vo.advisory->>'description', ''),
		       vo.severity, vo.cvss_score,
		       vo.advisory->>'cvss_vector',
		       vo.advisory->>'cvss_source',
		       NULLIF(vo.advisory->>'published_at', '')::timestamptz,
		       NULLIF(vo.advisory->>'modified_at', '')::timestamptz,
		       COALESCE(vo.advisory->'references_json', '[]'::jsonb),
		       vo.package_name, vo.installed_version, vo.ecosystem, vo.purl,
		       vo.manifest_path, vo.is_direct, vo.dependency_path, vo.affected_range, vo.fixed_version,
		       vo.fix_available, vo.scanner_name, vo.scanner_version, vo.evidence, vo.remediation,
		       vo.fingerprint, COALESCE(td.status, 'open'), COALESCE(td.reason, ''), td.updated_at, vo.created_at
		FROM paged vo
		JOIN projects p ON p.id = vo.project_id
		LEFT JOIN triage_decisions td ON td.occurrence_id = vo.id
		ORDER BY ` + orderBy + `, vo.id`
	}
	rows, err := s.pool.Query(r.Context(), listSQL, args...)

	if err != nil {
		writeError(w, 503, "Evidence unavailable. Please retry.")
		return
	}
	findings := []models.VulnerabilityFinding{}
	if err == nil {
		for rows.Next() {
			f, serr := scanVulnRow(rows)
			if serr == nil {
				findings = append(findings, f)
			}
		}
		rows.Close()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"findings":  findings,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleGetVulnerability(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid finding ID.")
		return
	}
	row := s.pool.QueryRow(r.Context(), `
		SELECT vo.id, vo.scan_id, vo.project_id, p.name, v.primary_id, v.aliases, v.title, v.description,
		       vo.severity, vo.cvss_score, v.cvss_vector, v.cvss_source, v.published_at, v.modified_at,
		       v.references_json, vo.package_name, vo.installed_version, vo.ecosystem, vo.purl,
		       vo.manifest_path, vo.is_direct, vo.dependency_path, vo.affected_range, vo.fixed_version,
		       vo.fix_available, vo.scanner_name, vo.scanner_version, vo.evidence, vo.remediation,
		       vo.fingerprint, COALESCE(td.status, 'open'), COALESCE(td.reason, ''), td.updated_at, vo.created_at
		FROM vulnerability_occurrences vo
		CROSS JOIN LATERAL jsonb_populate_record(NULL::vulnerabilities,vo.advisory) v
		JOIN projects p ON p.id = vo.project_id
		LEFT JOIN triage_decisions td ON td.occurrence_id = vo.id
		WHERE vo.id = $1
	`, id)
	f, err := scanVulnRow(row)
	if err != nil {
		writeError(w, http.StatusNotFound, "Vulnerability finding not found.")
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleTriageFinding(w http.ResponseWriter, r *http.Request) {
	occID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(occID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid finding ID.")
		return
	}
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload.")
		return
	}
	body.Status = strings.ToLower(strings.TrimSpace(body.Status))
	body.Reason = strings.TrimSpace(body.Reason)

	validStatuses := map[string]bool{
		"open": true, "in_progress": true, "accepted_risk": true, "false_positive": true, "resolved": true,
	}
	if !validStatuses[body.Status] {
		writeError(w, http.StatusBadRequest, "Invalid triage status.")
		return
	}
	if (body.Status == "accepted_risk" || body.Status == "false_positive") && len(body.Reason) < 5 {
		writeError(w, http.StatusBadRequest, "A justification reason (at least 5 characters) is required for accepted risk or false positive decisions.")
		return
	}

	var projectID, fp string
	err := s.pool.QueryRow(r.Context(), `SELECT project_id, fingerprint FROM vulnerability_occurrences WHERE id = $1`, occID).Scan(&projectID, &fp)
	if err != nil {
		writeError(w, http.StatusNotFound, "Finding not found.")
		return
	}

	_, err = s.pool.Exec(r.Context(), `
		INSERT INTO triage_decisions (occurrence_id, project_id, fingerprint, status, reason, updated_by, updated_at)
		VALUES ($1, $2, $3, $4, $5, 'local-user', NOW())
		ON CONFLICT (occurrence_id) DO UPDATE SET
			status = EXCLUDED.status,
			reason = EXCLUDED.reason,
			updated_at = NOW()
	`, occID, projectID, fp, body.Status, body.Reason)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save triage decision.")
		return
	}
	s.audit(r, "finding.triaged", "vulnerability_occurrence", occID, map[string]any{"status": body.Status, "reason": body.Reason})
	writeJSON(w, http.StatusOK, map[string]any{
		"occurrence_id": occID,
		"status":        body.Status,
		"reason":        body.Reason,
		"updated_at":    time.Now().UTC(),
	})
}

func (s *Server) handleScanDependencies(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	s.serveDependencies(w, r, id)
}

func (s *Server) handleListAllDependencies(w http.ResponseWriter, r *http.Request) {
	scanID := r.URL.Query().Get("scan_id")
	if scanID == "" {
		_ = s.pool.QueryRow(r.Context(), `
			SELECT id FROM scans WHERE project_id IN (SELECT id FROM projects WHERE archived_at IS NULL) AND status IN ('completed', 'completed_with_warnings')
			ORDER BY completed_at DESC NULLS LAST, created_at DESC LIMIT 1
		`).Scan(&scanID)
	}
	if scanID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"scan_id": "", "components": []models.Component{}, "edges": []models.DependencyEdge{}})
		return
	}
	s.serveDependencies(w, r, scanID)
}

func (s *Server) serveDependencies(w http.ResponseWriter, r *http.Request, scanID string) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT c.id, c.scan_id, c.bom_ref, c.name, c.version, c.ecosystem, c.purl, c.component_type,
		       c.supplier, c.hashes, c.licenses, c.is_direct, c.depth, c.is_dev, c.manifest_path,
		       c.source_scanner, c.metadata,
		       COALESCE(vs.cnt, 0), COALESCE(vs.max_sev, '')
		FROM components c
		LEFT JOIN (
			SELECT component_id, COUNT(*) AS cnt,
			       CASE MIN(CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END)
			            WHEN 1 THEN 'CRITICAL' WHEN 2 THEN 'HIGH' WHEN 3 THEN 'MEDIUM' WHEN 4 THEN 'LOW' ELSE 'UNKNOWN' END AS max_sev
			FROM vulnerability_occurrences
			WHERE scan_id = $1 AND component_id IS NOT NULL
			GROUP BY component_id
		) vs ON vs.component_id = c.id
		WHERE c.scan_id = $1
		ORDER BY vs.cnt DESC NULLS LAST, c.is_direct DESC, c.name ASC
	`, scanID)

	if err != nil {
		writeError(w, 503, "Evidence unavailable. Please retry.")
		return
	}
	comps := []models.Component{}
	if err == nil {
		for rows.Next() {
			var c models.Component
			var hRaw, lRaw, mRaw []byte
			if rows.Scan(&c.ID, &c.ScanID, &c.BOMRef, &c.Name, &c.Version, &c.Ecosystem, &c.PURL, &c.ComponentType,
				&c.Supplier, &hRaw, &lRaw, &c.IsDirect, &c.Depth, &c.IsDev, &c.ManifestPath,
				&c.SourceScanner, &mRaw, &c.VulnCount, &c.MaxSeverity) == nil {
				_ = json.Unmarshal(hRaw, &c.Hashes)
				_ = json.Unmarshal(lRaw, &c.Licenses)
				_ = json.Unmarshal(mRaw, &c.Metadata)
				if c.Hashes == nil {
					c.Hashes = map[string]string{}
				}
				if c.Licenses == nil {
					c.Licenses = []string{}
				}
				if c.Metadata == nil {
					c.Metadata = map[string]any{}
				}
				comps = append(comps, c)
			}
		}
		rows.Close()
	}

	edges := []models.DependencyEdge{}
	eRows, err := s.pool.Query(r.Context(), `
		SELECT parent_bom_ref, child_bom_ref, relationship_type, source_scanner
		FROM dependency_relationships WHERE scan_id = $1
	`, scanID)
	if err != nil {
		writeError(w, 503, "Relationships unavailable.")
		return
	}
	if err == nil {
		for eRows.Next() {
			var e models.DependencyEdge
			if eRows.Scan(&e.ParentBOMRef, &e.ChildBOMRef, &e.RelationshipType, &e.SourceScanner) == nil {
				edges = append(edges, e)
			}
		}
		eRows.Close()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":    scanID,
		"components": comps,
		"edges":      edges,
	})
}

func (s *Server) handleScanLicenses(w http.ResponseWriter, r *http.Request) {
	s.serveLicenses(w, r, chi.URLParam(r, "id"))
}

func (s *Server) handleListAllLicenses(w http.ResponseWriter, r *http.Request) {
	scanID := r.URL.Query().Get("scan_id")
	if scanID == "" {
		_ = s.pool.QueryRow(r.Context(), `
			SELECT id FROM scans WHERE project_id IN (SELECT id FROM projects WHERE archived_at IS NULL) AND status IN ('completed', 'completed_with_warnings')
			ORDER BY completed_at DESC NULLS LAST, created_at DESC LIMIT 1
		`).Scan(&scanID)
	}
	if scanID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"scan_id": "", "licenses": []models.LicenseFinding{}})
		return
	}
	s.serveLicenses(w, r, scanID)
}

func (s *Server) serveLicenses(w http.ResponseWriter, r *http.Request, scanID string) {
	if _, err := uuid.Parse(scanID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, scan_id, package_name, package_version, ecosystem, spdx_id, license_expression,
		       detection_source, confidence, evidence_path, evidence_excerpt, copyright_holders,
		       policy_status, conflict_reason, suggested_action
		FROM license_occurrences
		WHERE scan_id = $1
		ORDER BY CASE policy_status WHEN 'denied' THEN 1 WHEN 'restricted' THEN 2 WHEN 'review_required' THEN 3 WHEN 'unknown' THEN 4 ELSE 5 END, package_name ASC
	`, scanID)
	if err != nil {
		writeError(w, 503, "Evidence unavailable. Please retry.")
		return
	}
	out := []models.LicenseFinding{}
	if err == nil {
		for rows.Next() {
			var lf models.LicenseFinding
			var hRaw []byte
			if rows.Scan(&lf.ID, &lf.ScanID, &lf.PackageName, &lf.PackageVersion, &lf.Ecosystem, &lf.SPDXID,
				&lf.LicenseExpression, &lf.DetectionSource, &lf.Confidence, &lf.EvidencePath, &lf.EvidenceExcerpt,
				&hRaw, &lf.PolicyStatus, &lf.ConflictReason, &lf.SuggestedAction) == nil {
				_ = json.Unmarshal(hRaw, &lf.CopyrightHolders)
				if lf.CopyrightHolders == nil {
					lf.CopyrightHolders = []string{}
				}
				out = append(out, lf)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan_id": scanID, "licenses": out})
}

func (s *Server) handleScanSBOM(w http.ResponseWriter, r *http.Request) {
	scanID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(scanID); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid scan ID.")
		return
	}
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, scan_id, format, spec_version, tool_name, tool_version, component_count,
		       relationship_count, content_hash, size_bytes, validation_status, validation_notes, created_at
		FROM sboms WHERE scan_id = $1 ORDER BY format ASC
	`, scanID)
	out := []models.SBOMMeta{}
	if err == nil {
		for rows.Next() {
			var m models.SBOMMeta
			var nRaw []byte
			if rows.Scan(&m.ID, &m.ScanID, &m.Format, &m.SpecVersion, &m.ToolName, &m.ToolVersion, &m.ComponentCount,
				&m.RelationshipCount, &m.ContentHash, &m.SizeBytes, &m.ValidationStatus, &nRaw, &m.CreatedAt) == nil {
				_ = json.Unmarshal(nRaw, &m.ValidationNotes)
				if m.ValidationNotes == nil {
					m.ValidationNotes = []string{}
				}
				out = append(out, m)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"sboms": out})
}

func (s *Server) handleListAllSBOMs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT sb.id, sb.scan_id, sb.format, sb.spec_version, sb.tool_name, sb.tool_version, sb.component_count,
		       sb.relationship_count, sb.content_hash, sb.size_bytes, sb.validation_status, sb.validation_notes,
		       sb.created_at, p.name
		FROM sboms sb
		JOIN scans sc ON sc.id = sb.scan_id
		JOIN projects p ON p.id = sc.project_id
		ORDER BY sb.created_at DESC
	`)
	type sbomRow struct {
		models.SBOMMeta
		ProjectName string `json:"project_name"`
	}
	if err != nil {
		writeError(w, 503, "Evidence unavailable. Please retry.")
		return
	}
	out := []sbomRow{}
	if err == nil {
		for rows.Next() {
			var m sbomRow
			var nRaw []byte
			if rows.Scan(&m.ID, &m.ScanID, &m.Format, &m.SpecVersion, &m.ToolName, &m.ToolVersion, &m.ComponentCount,
				&m.RelationshipCount, &m.ContentHash, &m.SizeBytes, &m.ValidationStatus, &nRaw, &m.CreatedAt, &m.ProjectName) == nil {
				_ = json.Unmarshal(nRaw, &m.ValidationNotes)
				out = append(out, m)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"sboms": out})
}

func (s *Server) handleDownloadSBOM(w http.ResponseWriter, r *http.Request) {
	scanID := chi.URLParam(r, "id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "cyclonedx-json"
	}
	if format != "cyclonedx-json" && format != "spdx-json" {
		writeError(w, http.StatusBadRequest, "format must be cyclonedx-json or spdx-json.")
		return
	}
	var relPath string
	err := s.pool.QueryRow(r.Context(), `SELECT artifact_path FROM sboms WHERE scan_id = $1 AND format = $2`, scanID, format).Scan(&relPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "SBOM artifact not found for this scan and format.")
		return
	}
	data, err := s.store.ReadArtifact(relPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "SBOM file is no longer available on storage.")
		return
	}
	filename := fmt.Sprintf("supplyshield-%s-%s.json", scanID[:8], format)
	if r.URL.Query().Get("preview") == "true" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleScanReports(w http.ResponseWriter, r *http.Request) {
	scanID := chi.URLParam(r, "id")
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, scan_id, format, size_bytes, content_hash, created_at
		FROM reports WHERE scan_id = $1 ORDER BY format ASC
	`, scanID)
	out := []models.ReportMeta{}
	if err == nil {
		for rows.Next() {
			var m models.ReportMeta
			if rows.Scan(&m.ID, &m.ScanID, &m.Format, &m.SizeBytes, &m.ContentHash, &m.CreatedAt) == nil {
				out = append(out, m)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out})
}

func (s *Server) handleListAllReports(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT r.id, r.scan_id, r.format, r.size_bytes, r.content_hash, r.created_at, p.name, sc.status, sc.risk_score, sc.risk_grade
		FROM reports r
		JOIN scans sc ON sc.id = r.scan_id
		JOIN projects p ON p.id = sc.project_id
		ORDER BY r.created_at DESC
	`)
	type reportRow struct {
		models.ReportMeta
		ProjectName string   `json:"project_name"`
		ScanStatus  string   `json:"scan_status"`
		RiskScore   *float64 `json:"risk_score,omitempty"`
		RiskGrade   *string  `json:"risk_grade,omitempty"`
	}
	if err != nil {
		writeError(w, 503, "Evidence unavailable. Please retry.")
		return
	}
	out := []reportRow{}
	if err == nil {
		for rows.Next() {
			var m reportRow
			if rows.Scan(&m.ID, &m.ScanID, &m.Format, &m.SizeBytes, &m.ContentHash, &m.CreatedAt, &m.ProjectName, &m.ScanStatus, &m.RiskScore, &m.RiskGrade) == nil {
				out = append(out, m)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out})
}

func (s *Server) handleDownloadReportByID(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var scanID, format, relPath string
	err := s.pool.QueryRow(r.Context(), `SELECT scan_id, format, artifact_path FROM reports WHERE id = $1`, id).Scan(&scanID, &format, &relPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "Report not found.")
		return
	}
	s.sendReportFile(w, scanID, format, relPath)
}

func (s *Server) handleDownloadReportByScan(w http.ResponseWriter, r *http.Request) {
	scanID := chi.URLParam(r, "id")
	format := strings.ToLower(chi.URLParam(r, "format"))
	var relPath string
	err := s.pool.QueryRow(r.Context(), `SELECT artifact_path FROM reports WHERE scan_id = $1 AND format = $2`, scanID, format).Scan(&relPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "Report not found for this scan and format.")
		return
	}
	s.sendReportFile(w, scanID, format, relPath)
}

func (s *Server) sendReportFile(w http.ResponseWriter, scanID, format, relPath string) {
	data, err := s.store.ReadArtifact(relPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "Report file is unavailable.")
		return
	}
	ct := "application/octet-stream"
	switch format {
	case "json":
		ct = "application/json; charset=utf-8"
	case "csv":
		ct = "text/csv; charset=utf-8"
	case "html":
		ct = "text/html; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="supplyshield-report-%s.%s"`, scanID[:8], format))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, bytes.NewReader(data))
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	var p models.SecurityPolicy
	var allowed, review, restricted, denied, weights []byte
	err := s.pool.QueryRow(r.Context(), `
		SELECT id, name, version, allowed_licenses, review_licenses, restricted_licenses, denied_licenses, risk_weights, notes, updated_at
		FROM security_policies WHERE name = 'default' LIMIT 1
	`).Scan(&p.ID, &p.Name, &p.Version, &allowed, &review, &restricted, &denied, &weights, &p.Notes, &p.UpdatedAt)
	if err != nil {
		writeError(w, http.StatusNotFound, "Default security policy not found.")
		return
	}
	_ = json.Unmarshal(allowed, &p.AllowedLicenses)
	_ = json.Unmarshal(review, &p.ReviewLicenses)
	_ = json.Unmarshal(restricted, &p.RestrictedLicenses)
	_ = json.Unmarshal(denied, &p.DeniedLicenses)
	_ = json.Unmarshal(weights, &p.RiskWeights)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version            string             `json:"version"`
		AllowedLicenses    []string           `json:"allowed_licenses"`
		ReviewLicenses     []string           `json:"review_licenses"`
		RestrictedLicenses []string           `json:"restricted_licenses"`
		DeniedLicenses     []string           `json:"denied_licenses"`
		RiskWeights        models.RiskWeights `json:"risk_weights"`
		Notes              string             `json:"notes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload.")
		return
	}
	wgt := body.RiskWeights
	if wgt.MaxScore != 100 || wgt.CriticalVulnWeight < 0 || wgt.HighVulnWeight < 0 || wgt.MediumVulnWeight < 0 || wgt.LowVulnWeight < 0 || wgt.DeniedLicenseWeight < 0 || wgt.RestrictedLicenseWeight < 0 || wgt.UnknownLicenseWeight < 0 || wgt.MissingMetadataWeight < 0 || wgt.DirectVulnMultiplier <= 0 || wgt.UnfixedVulnMultiplier <= 0 {
		writeError(w, 400, "Use nonnegative weights, positive multipliers and a 100 point scale.")
		return
	}
	if body.Version == "" {
		body.Version = "1.0.1"
	}
	aJSON, _ := json.Marshal(body.AllowedLicenses)
	rvJSON, _ := json.Marshal(body.ReviewLicenses)
	rsJSON, _ := json.Marshal(body.RestrictedLicenses)
	dJSON, _ := json.Marshal(body.DeniedLicenses)
	wJSON, _ := json.Marshal(body.RiskWeights)

	_, err := s.pool.Exec(r.Context(), `
		UPDATE security_policies SET
			version = $1,
			allowed_licenses = $2::jsonb,
			review_licenses = $3::jsonb,
			restricted_licenses = $4::jsonb,
			denied_licenses = $5::jsonb,
			risk_weights = $6::jsonb,
			notes = $7,
			updated_at = NOW()
		WHERE name = 'default'
	`, body.Version, string(aJSON), string(rvJSON), string(rsJSON), string(dJSON), string(wJSON), body.Notes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update security policy.")
		return
	}
	s.audit(r, "policy.updated", "security_policy", "default", map[string]any{"version": body.Version})
	s.handleGetPolicy(w, r)
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, action, entity_type, entity_id, actor, metadata, created_at
		FROM audit_logs ORDER BY created_at DESC LIMIT 100
	`)
	type logRow struct {
		ID         int64          `json:"id"`
		Action     string         `json:"action"`
		EntityType string         `json:"entity_type"`
		EntityID   *string        `json:"entity_id,omitempty"`
		Actor      string         `json:"actor"`
		Metadata   map[string]any `json:"metadata"`
		CreatedAt  time.Time      `json:"created_at"`
	}
	out := []logRow{}
	if err == nil {
		for rows.Next() {
			var lr logRow
			var mRaw []byte
			if rows.Scan(&lr.ID, &lr.Action, &lr.EntityType, &lr.EntityID, &lr.Actor, &mRaw, &lr.CreatedAt) == nil {
				_ = json.Unmarshal(mRaw, &lr.Metadata)
				out = append(out, lr)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	spec := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "SupplyShield API",
			"version":     "1.0.0",
			"description": "Real-world Software Composition Analysis & Supply Chain Security Platform API.",
		},
		"paths": map[string]any{
			"/api/health":                     map[string]any{"get": map[string]any{"summary": "API & database health check"}},
			"/api/dashboard":                  map[string]any{"get": map[string]any{"summary": "Aggregated security overview metrics"}},
			"/api/projects":                   map[string]any{"get": map[string]any{"summary": "List projects"}, "post": map[string]any{"summary": "Create project"}},
			"/api/projects/{id}":              map[string]any{"get": map[string]any{"summary": "Get project details"}, "delete": map[string]any{"summary": "Delete project"}},
			"/api/projects/{id}/history":      map[string]any{"get": map[string]any{"summary": "Project scan history"}},
			"/api/projects/{id}/compare":      map[string]any{"get": map[string]any{"summary": "Compare two scans"}},
			"/api/scans":                      map[string]any{"get": map[string]any{"summary": "List scans"}, "post": map[string]any{"summary": "Start scan (GitHub URL, ZIP, or SBOM)"}},
			"/api/scans/{id}":                 map[string]any{"get": map[string]any{"summary": "Get scan details"}},
			"/api/scans/{id}/cancel":          map[string]any{"post": map[string]any{"summary": "Cancel running/queued scan"}},
			"/api/scans/{id}/retry":           map[string]any{"post": map[string]any{"summary": "Retry failed/cancelled/partial scan"}},
			"/api/scans/{id}/events":          map[string]any{"get": map[string]any{"summary": "SSE live scan events stream"}},
			"/api/scans/{id}/vulnerabilities": map[string]any{"get": map[string]any{"summary": "List vulnerabilities for scan"}},
			"/api/scans/{id}/dependencies":    map[string]any{"get": map[string]any{"summary": "List dependency graph components and edges"}},
			"/api/scans/{id}/licenses":        map[string]any{"get": map[string]any{"summary": "List license findings for scan"}},
			"/api/scans/{id}/sbom":            map[string]any{"get": map[string]any{"summary": "Get SBOM metadata for scan"}},
			"/api/scans/{id}/sbom/download":   map[string]any{"get": map[string]any{"summary": "Download CycloneDX or SPDX JSON SBOM"}},
			"/api/vulnerabilities":            map[string]any{"get": map[string]any{"summary": "Search & filter vulnerabilities across latest scans"}},
			"/api/vulnerabilities/{id}":       map[string]any{"get": map[string]any{"summary": "Get vulnerability finding details"}},
			"/api/findings/{id}/triage":       map[string]any{"patch": map[string]any{"summary": "Record triage decision"}},
			"/api/reports/{id}":               map[string]any{"get": map[string]any{"summary": "Download generated report"}},
			"/api/policies":                   map[string]any{"get": map[string]any{"summary": "Get license & risk policy"}, "put": map[string]any{"summary": "Update license & risk policy"}},
		},
	}
	writeJSON(w, http.StatusOK, spec)
}

func (s *Server) audit(r *http.Request, action, entityType, entityID string, meta map[string]any) {
	if meta == nil {
		meta = map[string]any{}
	}
	mJSON, _ := json.Marshal(meta)
	_, _ = s.pool.Exec(r.Context(), `
		INSERT INTO audit_logs (action, entity_type, entity_id, actor, metadata)
		VALUES ($1, $2, $3, 'local-user', $4::jsonb)
	`, action, entityType, entityID, string(mJSON))
}
