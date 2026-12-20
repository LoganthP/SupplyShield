package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supplyshield/backend/internal/models"
)

type Client struct {
	BinPath    string
	APIBaseURL string
	APITimeout time.Duration
	CacheTTL   time.Duration
	HTTPClient *http.Client
	Pool       *pgxpool.Pool
}

func NewClient(binPath, apiBaseURL string, apiTimeout, cacheTTL time.Duration, pool *pgxpool.Pool) *Client {
	return &Client{
		BinPath:    binPath,
		APIBaseURL: strings.TrimRight(apiBaseURL, "/"),
		APITimeout: apiTimeout,
		CacheTTL:   cacheTTL,
		HTTPClient: &http.Client{Timeout: apiTimeout},
		Pool:       pool,
	}
}

func (c *Client) Version(ctx context.Context) string {
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, c.BinPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "unavailable"
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return "unknown"
}

type RawOutput struct {
	Results []RawResult `json:"results"`
}

type RawResult struct {
	Source   RawSource    `json:"source"`
	Packages []RawPackage `json:"packages"`
}

type RawSource struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type RawPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Vulnerabilities []RawVuln `json:"vulnerabilities"`
	Groups          []struct {
		IDs         []string `json:"ids"`
		Aliases     []string `json:"aliases"`
		MaxSeverity string   `json:"max_severity"`
	} `json:"groups"`
	DependencyGroups []string `json:"dependency_groups"`
}

type RawVuln struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Aliases          []string       `json:"aliases"`
	Published        string         `json:"published"`
	Modified         string         `json:"modified"`
	Severity         []RawSeverity  `json:"severity"`
	Affected         []RawAffected  `json:"affected"`
	References       []RawReference `json:"references"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

type RawSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type RawAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced,omitempty"`
			Fixed      string `json:"fixed,omitempty"`
			LastAff    string `json:"last_affected,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

type RawReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type NormalizedFinding struct {
	PrimaryID        string
	Aliases          []string
	Title            string
	Description      string
	Severity         string
	CVSSScore        *float64
	CVSSVector       *string
	CVSSSource       *string
	PublishedAt      *time.Time
	ModifiedAt       *time.Time
	References       []models.VulnerabilityReference
	PackageName      string
	InstalledVersion string
	Ecosystem        string
	PURL             string
	ManifestPath     string
	IsDev            bool
	AffectedRange    string
	FixedVersion     string
	FixAvailable     bool
	MaxSeverityHint  string
	RawAdvisory      map[string]any
}

type ScanPackage struct {
	Name      string
	Version   string
	Ecosystem string
	PURL      string
	Manifest  string
	IsDev     bool
}

type ScanResult struct {
	Findings []NormalizedFinding
	Packages []ScanPackage
	Warnings []string
	Version  string
}

func (c *Client) ScanDirectory(ctx context.Context, workspaceDir string, includeDev bool) (*ScanResult, error) {
	args := []string{"scan", "source", "--format", "json", "--all-packages", "-r", workspaceDir}
	return c.runScanner(ctx, args, workspaceDir, includeDev)
}

func (c *Client) ScanSBOM(ctx context.Context, sbomPath string, includeDev bool) (*ScanResult, error) {
	args := []string{"scan", "source", "--format", "json", "--all-packages", "--sbom", sbomPath}
	res, err := c.runScanner(ctx, args, filepath.Dir(sbomPath), includeDev)
	if err == nil {
		return res, nil
	}
	// Try OSV-Scanner legacy invocation just in case a flag differs
	legacyArgs := []string{"--format", "json", "--all-packages", "--sbom", sbomPath}
	return c.runScanner(ctx, legacyArgs, filepath.Dir(sbomPath), includeDev)
}

func (c *Client) runScanner(ctx context.Context, args []string, workspaceDir string, includeDev bool) (*ScanResult, error) {
	ver := c.Version(ctx)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.BinPath, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("execute osv-scanner: %w", err)
		}
	}

	// Exit codes: 0 = no vulns, 1 = vulns found, 128 = no packages found
	if exitCode == 128 {
		return &ScanResult{
			Version:  ver,
			Warnings: []string{"OSV-Scanner found no supported dependency manifests or lockfiles."},
		}, nil
	}
	if exitCode != 0 && exitCode != 1 {
		stderrMsg := strings.TrimSpace(stderr.String())
		if len(stderrMsg) > 500 {
			stderrMsg = stderrMsg[:500]
		}
		if stdout.Len() == 0 {
			return nil, fmt.Errorf("osv-scanner exited with code %d: %s", exitCode, stderrMsg)
		}
	}

	var parsed RawOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		// Sometimes stderr/warnings leak before JSON or output is empty
		if idx := bytes.IndexByte(stdout.Bytes(), '{'); idx >= 0 {
			if jerr := json.Unmarshal(stdout.Bytes()[idx:], &parsed); jerr != nil {
				return nil, fmt.Errorf("parse osv-scanner JSON output: %w", err)
			}
		} else {
			return nil, fmt.Errorf("parse osv-scanner JSON output: %w", err)
		}
	}

	res := &ScanResult{Version: ver}
	if stderrStr := strings.TrimSpace(stderr.String()); stderrStr != "" && exitCode == 1 {
		// Filter out routine progress lines and strip internal workspace paths
		var noteworthy []string
		for _, line := range strings.Split(stderrStr, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "scanning dir ") ||
				strings.HasPrefix(lower, "starting filesystem walk") ||
				strings.HasPrefix(lower, "scanned ") ||
				strings.HasPrefix(lower, "total ") {
				continue
			}
			if strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "timeout") || strings.Contains(lower, "warning") {
				sanitized := strings.ReplaceAll(trimmed, workspaceDir, "<workspace>")
				sanitized = strings.ReplaceAll(sanitized, strings.TrimPrefix(workspaceDir, "/"), "<workspace>")
				noteworthy = append(noteworthy, sanitized)
			}
		}
		if len(noteworthy) > 0 {
			res.Warnings = append(res.Warnings, "OSV-Scanner reported warnings. Vulnerability coverage may be incomplete.")
		}
	}

	absRoot, _ := filepath.Abs(workspaceDir)
	for _, r := range parsed.Results {
		manifest := r.Source.Path
		if rel, rerr := filepath.Rel(absRoot, manifest); rerr == nil && !strings.HasPrefix(rel, "..") {
			manifest = filepath.ToSlash(rel)
		}
		for _, p := range r.Packages {
			isDev := false
			for _, dg := range p.DependencyGroups {
				if strings.EqualFold(dg, "dev") {
					isDev = true
					break
				}
			}
			if isDev && !includeDev {
				continue
			}
			res.Packages = append(res.Packages, ScanPackage{
				Name:      p.Package.Name,
				Version:   p.Package.Version,
				Ecosystem: NormalizeEcosystem(p.Package.Ecosystem),
				PURL:      p.Package.PURL,
				Manifest:  manifest,
				IsDev:     isDev,
			})

			// Build group max severity hint map
			groupMax := make(map[string]string)
			for _, g := range p.Groups {
				for _, id := range g.IDs {
					if g.MaxSeverity != "" {
						groupMax[id] = g.MaxSeverity
					}
				}
			}

			for _, v := range p.Vulnerabilities {
				nf := normalizeVuln(v, p.Package.Name, p.Package.Version, p.Package.Ecosystem, p.Package.PURL, manifest, isDev, groupMax[v.ID])
				res.Findings = append(res.Findings, nf)
			}
		}
	}

	// Best-effort enrichment via OSV.dev API for missing descriptions/CVSS/references
	enrichedWarnings := c.enrichFindings(ctx, res.Findings)
	res.Warnings = append(res.Warnings, enrichedWarnings...)

	return res, nil
}

// QueryBatch queries api.osv.dev/v1/querybatch directly for imported SBOM components if CLI SBOM scan fails.
func (c *Client) QueryBatch(ctx context.Context, comps []models.Component) (*ScanResult, error) {
	type query struct {
		Package map[string]string `json:"package"`
		Version string            `json:"version,omitempty"`
	}
	var queries []query
	var idxMap []models.Component

	for _, comp := range comps {
		if comp.PURL != nil && *comp.PURL != "" {
			queries = append(queries, query{Package: map[string]string{"purl": *comp.PURL}})
			idxMap = append(idxMap, comp)
		} else if comp.Name != "" && comp.Version != "" && comp.Ecosystem != "" && comp.Ecosystem != "unknown" {
			eco := toOSVEcosystem(comp.Ecosystem)
			if eco != "" {
				queries = append(queries, query{
					Package: map[string]string{"name": comp.Name, "ecosystem": eco},
					Version: comp.Version,
				})
				idxMap = append(idxMap, comp)
			}
		}
	}
	if len(queries) == 0 {
		return &ScanResult{
			Version:  "osv.dev-api",
			Warnings: []string{"No components had PURL or ecosystem/version metadata required for OSV.dev lookup."},
		}, nil
	}

	res := &ScanResult{Version: "osv.dev-api"}
	const batchSize = 500
	for start := 0; start < len(queries); start += batchSize {
		end := start + batchSize
		if end > len(queries) {
			end = len(queries)
		}
		payload, _ := json.Marshal(map[string]any{"queries": queries[start:end]})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.APIBaseURL+"/v1/querybatch", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("OSV.dev querybatch unavailable: %w", err)
		}
		var br struct {
			Results []struct {
				Vulns []struct {
					ID       string `json:"id"`
					Modified string `json:"modified"`
				} `json:"vulns"`
			} `json:"results"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 20*1024*1024)).Decode(&br)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || err != nil {
			return nil, fmt.Errorf("OSV.dev querybatch failed (HTTP %d)", resp.StatusCode)
		}

		for i, r := range br.Results {
			comp := idxMap[start+i]
			purl := ""
			if comp.PURL != nil {
				purl = *comp.PURL
			}
			for _, v := range r.Vulns {
				adv, aerr := c.fetchAdvisory(ctx, v.ID)
				if aerr != nil || adv == nil {
					res.Findings = append(res.Findings, NormalizedFinding{
						PrimaryID:        v.ID,
						Title:            v.ID,
						Description:      "Advisory details could not be fetched from OSV.dev at scan time.",
						Severity:         "UNKNOWN",
						PackageName:      comp.Name,
						InstalledVersion: comp.Version,
						Ecosystem:        comp.Ecosystem,
						PURL:             purl,
					})
					continue
				}
				res.Findings = append(res.Findings, normalizeVuln(*adv, comp.Name, comp.Version, comp.Ecosystem, purl, "", comp.IsDev, ""))
			}
		}
	}
	return res, nil
}

func (c *Client) enrichFindings(ctx context.Context, findings []NormalizedFinding) []string {
	var warnings []string
	seen := make(map[string]*RawVuln)
	apiFailed := false

	for i := range findings {
		f := &findings[i]
		// Only fetch if description, CVSS, or references are sparse
		if f.Description != "" && f.CVSSScore != nil && len(f.References) > 0 {
			continue
		}
		if apiFailed {
			continue
		}
		adv, ok := seen[f.PrimaryID]
		if !ok {
			var err error
			adv, err = c.fetchAdvisory(ctx, f.PrimaryID)
			if err != nil {
				apiFailed = true
				warnings = append(warnings, "OSV.dev API enrichment was unreachable; using OSV-Scanner embedded output only.")
				continue
			}
			seen[f.PrimaryID] = adv
		}
		if adv == nil {
			continue
		}
		enriched := normalizeVuln(*adv, f.PackageName, f.InstalledVersion, f.Ecosystem, f.PURL, f.ManifestPath, f.IsDev, f.MaxSeverityHint)
		if f.Title == f.PrimaryID && enriched.Title != "" {
			f.Title = enriched.Title
		}
		if f.Description == "" {
			f.Description = enriched.Description
		}
		if len(f.Aliases) == 0 {
			f.Aliases = enriched.Aliases
		}
		if f.CVSSScore == nil && enriched.CVSSScore != nil {
			f.CVSSScore = enriched.CVSSScore
			f.CVSSVector = enriched.CVSSVector
			f.CVSSSource = enriched.CVSSSource
		}
		if f.Severity == "UNKNOWN" && enriched.Severity != "UNKNOWN" {
			f.Severity = enriched.Severity
		}
		if f.PublishedAt == nil {
			f.PublishedAt = enriched.PublishedAt
		}
		if f.ModifiedAt == nil {
			f.ModifiedAt = enriched.ModifiedAt
		}
		if len(f.References) == 0 {
			f.References = enriched.References
		}
		if f.FixedVersion == "" && enriched.FixedVersion != "" {
			f.FixedVersion = enriched.FixedVersion
			f.FixAvailable = true
		}
		if f.AffectedRange == "" && enriched.AffectedRange != "" {
			f.AffectedRange = enriched.AffectedRange
		}
	}
	return warnings
}

func (c *Client) fetchAdvisory(ctx context.Context, id string) (*RawVuln, error) {
	if c.Pool != nil {
		var cached []byte
		err := c.Pool.QueryRow(ctx, `SELECT payload FROM osv_cache WHERE vuln_id = $1 AND expires_at > NOW()`, id).Scan(&cached)
		if err == nil && len(cached) > 0 {
			var v RawVuln
			if json.Unmarshal(cached, &v) == nil {
				return &v, nil
			}
		}
	}

	rctx, cancel := context.WithTimeout(ctx, c.APITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, c.APIBaseURL+"/v1/vulns/"+id, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SupplyShield/1.0")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OSV.dev returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var v RawVuln
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	if c.Pool != nil {
		_, _ = c.Pool.Exec(ctx, `
			INSERT INTO osv_cache (vuln_id, payload, fetched_at, expires_at)
			VALUES ($1, $2::jsonb, NOW(), $3)
			ON CONFLICT (vuln_id) DO UPDATE SET payload = EXCLUDED.payload, fetched_at = NOW(), expires_at = EXCLUDED.expires_at
		`, id, string(body), time.Now().UTC().Add(c.CacheTTL))
	}
	return &v, nil
}

func normalizeVuln(v RawVuln, pkgName, pkgVer, eco, purl, manifest string, isDev bool, maxSevHint string) NormalizedFinding {
	title := strings.TrimSpace(v.Summary)
	if title == "" {
		title = v.ID
	}
	desc := strings.TrimSpace(v.Details)
	if desc == "" && v.Summary != "" {
		desc = v.Summary
	}

	var score *float64
	var vector *string
	var source *string
	sev := "UNKNOWN"

	// 1. Check database_specific.severity if provided (e.g., GHSA MODERATE/HIGH/CRITICAL/LOW)
	if v.DatabaseSpecific != nil {
		if ds, ok := v.DatabaseSpecific["severity"].(string); ok && ds != "" {
			sev = NormalizeSeverity(ds)
		}
	}

	// 2. Check CVSS numeric score from max_severity hint if available
	if maxSevHint != "" {
		if parsedScore, err := strconv.ParseFloat(maxSevHint, 64); err == nil {
			s := parsedScore
			score = &s
			src := "OSV-Scanner group max_severity"
			source = &src
			if sev == "UNKNOWN" {
				sev = SeverityFromCVSS(parsedScore)
			}
		}
	}

	// 3. Extract CVSS vector/score from v.Severity
	for _, s := range v.Severity {
		if s.Score == "" {
			continue
		}
		vec := s.Score
		if parsed, err := strconv.ParseFloat(s.Score, 64); err == nil {
			sc := parsed
			score = &sc
			src := s.Type
			source = &src
			sev = SeverityFromCVSS(parsed)
		} else {
			vector = &vec
			if src := s.Type; src != "" && source == nil {
				source = &src
			}
		}
	}

	// 4. Extract affected range & fixed version matching this package
	var affectedParts []string
	var fixedVersions []string
	normEco := NormalizeEcosystem(eco)

	for _, aff := range v.Affected {
		if aff.Package.Name != "" && !strings.EqualFold(aff.Package.Name, pkgName) {
			continue
		}
		for _, r := range aff.Ranges {
			var intro, fixed, lastAff string
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					intro = ev.Introduced
				}
				if ev.Fixed != "" {
					fixed = ev.Fixed
					fixedVersions = appendUnique(fixedVersions, ev.Fixed)
				}
				if ev.LastAff != "" {
					lastAff = ev.LastAff
				}
			}
			switch {
			case intro != "" && fixed != "":
				affectedParts = appendUnique(affectedParts, fmt.Sprintf(">=%s, <%s", intro, fixed))
			case intro != "" && lastAff != "":
				affectedParts = appendUnique(affectedParts, fmt.Sprintf(">=%s, <=%s", intro, lastAff))
			case fixed != "":
				affectedParts = appendUnique(affectedParts, fmt.Sprintf("<%s", fixed))
			case intro != "":
				affectedParts = appendUnique(affectedParts, fmt.Sprintf(">=%s", intro))
			}
		}
	}

	fixedStr := strings.Join(fixedVersions, ", ")
	if len(fixedVersions) > 0 {
		// Pick first concrete fixed version as primary recommendation; keep full list in evidence
		fixedStr = fixedVersions[0]
	}

	var pub, mod *time.Time
	if v.Published != "" {
		if t, err := time.Parse(time.RFC3339, v.Published); err == nil {
			pub = &t
		}
	}
	if v.Modified != "" {
		if t, err := time.Parse(time.RFC3339, v.Modified); err == nil {
			mod = &t
		}
	}

	refs := make([]models.VulnerabilityReference, 0, len(v.References))
	for _, r := range v.References {
		if r.URL != "" {
			refs = append(refs, models.VulnerabilityReference{Type: r.Type, URL: r.URL})
		}
	}

	return NormalizedFinding{
		PrimaryID:        v.ID,
		Aliases:          v.Aliases,
		Title:            title,
		Description:      desc,
		Severity:         sev,
		CVSSScore:        score,
		CVSSVector:       vector,
		CVSSSource:       source,
		PublishedAt:      pub,
		ModifiedAt:       mod,
		References:       refs,
		PackageName:      pkgName,
		InstalledVersion: pkgVer,
		Ecosystem:        normEco,
		PURL:             purl,
		ManifestPath:     manifest,
		IsDev:            isDev,
		AffectedRange:    strings.Join(affectedParts, " | "),
		FixedVersion:     fixedStr,
		FixAvailable:     len(fixedVersions) > 0,
		MaxSeverityHint:  maxSevHint,
	}
}

func NormalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func NormalizeEcosystem(eco string) string {
	low := strings.ToLower(strings.TrimSpace(eco))
	switch {
	case strings.HasPrefix(low, "npm") || low == "javascript" || low == "node":
		return "npm"
	case strings.HasPrefix(low, "pypi") || low == "python":
		return "PyPI"
	case strings.HasPrefix(low, "go") || low == "golang":
		return "Go"
	case strings.HasPrefix(low, "maven") || low == "java":
		return "Maven"
	case strings.HasPrefix(low, "crates") || low == "cargo" || low == "rust":
		return "crates.io"
	case low == "":
		return "unknown"
	default:
		return strings.TrimSpace(eco)
	}
}

func toOSVEcosystem(eco string) string {
	switch strings.ToLower(eco) {
	case "npm", "javascript":
		return "npm"
	case "pypi", "python":
		return "PyPI"
	case "go", "golang":
		return "Go"
	case "maven", "java":
		return "Maven"
	case "crates.io", "cargo", "rust":
		return "crates.io"
	default:
		return eco
	}
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
