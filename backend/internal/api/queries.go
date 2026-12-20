package api

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/supplyshield/backend/internal/models"
)

func (s *Server) queryProjects(ctx context.Context, filterID string) []models.Project {
	var args []any
	where := "WHERE p.archived_at IS NULL"
	if filterID != "" {
		where = "WHERE p.id = $1"
		args = append(args, filterID)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.id, p.name, p.description, p.source_type, p.repository_url, p.owner, p.repo_name,
		       p.provider, p.default_branch, p.created_at, p.updated_at,
		       ls.id, ls.status, ls.risk_score, ls.risk_grade, COALESCE(ls.completed_at, ls.created_at),
		       ls.summary,
		       COALESCE(sc.cnt, 0)
		FROM projects p
		LEFT JOIN LATERAL (
			SELECT id, status, risk_score, risk_grade, completed_at, created_at, summary
			FROM scans
			WHERE project_id = p.id
			ORDER BY created_at DESC
			LIMIT 1
		) ls ON TRUE
		LEFT JOIN (
			SELECT project_id, COUNT(*) AS cnt FROM scans GROUP BY project_id
		) sc ON sc.project_id = p.id
		`+where+`
		ORDER BY COALESCE(ls.risk_score, -1) DESC, p.updated_at DESC
	`, args...)
	out := []models.Project{}
	if err != nil {
		return nil
	}
	defer rows.Close()

	for rows.Next() {
		var p models.Project
		var sumRaw []byte
		if err := rows.Scan(
			&p.ID, &p.Name, &p.Description, &p.SourceType, &p.RepositoryURL, &p.Owner, &p.RepoName,
			&p.Provider, &p.DefaultBranch, &p.CreatedAt, &p.UpdatedAt,
			&p.LatestScanID, &p.LatestStatus, &p.LatestRisk, &p.LatestGrade, &p.LatestScanDate,
			&sumRaw, &p.ScanCount,
		); err == nil {
			if len(sumRaw) > 0 {
				var sum models.ScanSummary
				if json.Unmarshal(sumRaw, &sum) == nil {
					p.VulnSummary = &sum
				}
			}
			out = append(out, p)
		} else {
			return nil
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *Server) queryScans(ctx context.Context, sql string, args ...any) []models.Scan {
	rows, err := s.pool.Query(ctx, sql, args...)
	out := []models.Scan{}
	if err != nil {
		return nil
	}
	defer rows.Close()

	for rows.Next() {
		var sc models.Scan
		var optsRaw, verRaw, sumRaw, rbRaw, warnRaw, spRaw []byte
		if err := rows.Scan(
			&sc.ID, &sc.ProjectID, &sc.ProjectName, &sc.Status, &sc.SourceType, &sc.SourceRef, &sc.CommitSHA,
			&optsRaw, &verRaw, &sumRaw, &sc.RiskScore, &sc.RiskGrade, &rbRaw, &sc.PolicyVersion,
			&warnRaw, &sc.ErrorMessage, &sc.CancelRequested, &spRaw, &sc.LastHeartbeatAt, &sc.ParentScanID, &sc.RetryScope,
			&sc.StartedAt, &sc.CompletedAt, &sc.DurationMS,
			&sc.CreatedAt, &sc.UpdatedAt,
		); err == nil {
			_ = json.Unmarshal(optsRaw, &sc.Options)
			_ = json.Unmarshal(verRaw, &sc.ScannerVersions)
			_ = json.Unmarshal(sumRaw, &sc.Summary)
			_ = json.Unmarshal(rbRaw, &sc.RiskBreakdown)
			_ = json.Unmarshal(warnRaw, &sc.Warnings)
			_ = json.Unmarshal(spRaw, &sc.StageProgress)
			if sc.ScannerVersions == nil {
				sc.ScannerVersions = map[string]string{}
			}
			if sc.RiskBreakdown == nil {
				sc.RiskBreakdown = map[string]any{}
			}
			if sc.Warnings == nil {
				sc.Warnings = []string{}
			}
			if sc.StageProgress == nil {
				sc.StageProgress = map[string]any{}
			}
			out = append(out, sc)
		} else {
			return nil
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *Server) fetchScanEvents(ctx context.Context, scanID string, afterID int64) []models.ScanEvent {
	rows, err := s.pool.Query(ctx, `
		SELECT id, scan_id, stage, level, message, details, created_at
		FROM scan_events
		WHERE scan_id = $1 AND id > $2
		ORDER BY id ASC
	`, scanID, afterID)
	out := []models.ScanEvent{}
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var ev models.ScanEvent
		var dRaw []byte
		if rows.Scan(&ev.ID, &ev.ScanID, &ev.Stage, &ev.Level, &ev.Message, &dRaw, &ev.CreatedAt) == nil {
			_ = json.Unmarshal(dRaw, &ev.Details)
			if ev.Details == nil {
				ev.Details = map[string]any{}
			}
			out = append(out, ev)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func scanVulnRow(row pgx.Row) (models.VulnerabilityFinding, error) {
	var f models.VulnerabilityFinding
	var aliasesRaw, refsRaw, pathRaw, evRaw, remRaw []byte
	err := row.Scan(
		&f.ID, &f.ScanID, &f.ProjectID, &f.ProjectName, &f.PrimaryID, &aliasesRaw, &f.Title, &f.Description,
		&f.Severity, &f.CVSSScore, &f.CVSSVector, &f.CVSSSource, &f.PublishedAt, &f.ModifiedAt,
		&refsRaw, &f.PackageName, &f.InstalledVersion, &f.Ecosystem, &f.PURL,
		&f.ManifestPath, &f.IsDirect, &pathRaw, &f.AffectedRange, &f.FixedVersion,
		&f.FixAvailable, &f.ScannerName, &f.ScannerVersion, &evRaw, &remRaw,
		&f.Fingerprint, &f.TriageStatus, &f.TriageReason, &f.TriageUpdatedAt, &f.CreatedAt,
	)
	if err != nil {
		return f, err
	}
	_ = json.Unmarshal(aliasesRaw, &f.Aliases)
	_ = json.Unmarshal(refsRaw, &f.References)
	_ = json.Unmarshal(pathRaw, &f.DependencyPath)
	_ = json.Unmarshal(evRaw, &f.Evidence)
	_ = json.Unmarshal(remRaw, &f.Remediation)
	if f.Aliases == nil {
		f.Aliases = []string{}
	}
	if f.References == nil {
		f.References = []models.VulnerabilityReference{}
	}
	if f.DependencyPath == nil {
		f.DependencyPath = []string{}
	}
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	if f.Remediation == nil {
		f.Remediation = map[string]any{}
	}
	return f, nil
}
