package reports

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/supplyshield/backend/internal/models"
)

type Bundle struct {
	Project         models.Project                `json:"project"`
	Scan            models.Scan                   `json:"scan"`
	Ecosystems      []models.EcosystemInfo        `json:"ecosystems"`
	Components      []models.Component            `json:"components"`
	Vulnerabilities []models.VulnerabilityFinding `json:"vulnerabilities"`
	Licenses        []models.LicenseFinding       `json:"licenses"`
	SBOMs           []models.SBOMMeta             `json:"sboms"`
	GeneratedAt     time.Time                     `json:"generated_at"`
}

func BuildJSON(b Bundle) ([]byte, error) {
	b.GeneratedAt = time.Now().UTC()
	return json.MarshalIndent(b, "", "  ")
}

func BuildCSV(b Bundle) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"Vulnerability ID",
		"Severity",
		"CVSS Score",
		"Package",
		"Installed Version",
		"Ecosystem",
		"Direct",
		"Affected Range",
		"Fixed Version",
		"Manifest",
		"Triage Status",
		"Scanner",
		"Title",
	})
	for _, v := range b.Vulnerabilities {
		cvss := ""
		if v.CVSSScore != nil {
			cvss = fmt.Sprintf("%.1f", *v.CVSSScore)
		}
		fixed := ""
		if v.FixedVersion != nil {
			fixed = *v.FixedVersion
		}
		aff := ""
		if v.AffectedRange != nil {
			aff = *v.AffectedRange
		}
		manifest := ""
		if v.ManifestPath != nil {
			manifest = *v.ManifestPath
		}
		direct := "unclassified"
		if len(v.DependencyPath) > 1 {
			direct = "transitive"
		}
		if v.IsDirect {
			direct = "direct"
		}
		row := []string{
			v.PrimaryID,
			v.Severity,
			cvss,
			v.PackageName,
			v.InstalledVersion,
			v.Ecosystem,
			direct,
			aff,
			fixed,
			manifest,
			v.TriageStatus,
			v.ScannerName,
			v.Title}
		for i, v := range row {
			t := strings.TrimSpace(v)
			if t != "" && strings.ContainsAny(t[:1], "=+-@") {
				row[i] = "'" + v
			}
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": strings.Join,
	"deref": func(s *string) string {
		if s == nil {
			return "—"
		}
		return *s
	},
	"derefFloat": func(f *float64) string {
		if f == nil {
			return "—"
		}
		return fmt.Sprintf("%.1f", *f)
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SupplyShield Security Report — {{.Project.Name}}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
  .wrap { max-width: 1100px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px; }
  h1 { margin: 0 0 4px; font-size: 24px; }
  h2 { margin: 28px 0 12px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
  .muted { color: #64748b; font-size: 13px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 20px 0; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi .val { font-size: 22px; font-weight: 700; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; font-size: 12px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .CRITICAL { background: #fee2e2; color: #991b1b; }
  .HIGH { background: #ffedd5; color: #9a3412; }
  .MEDIUM { background: #fef3c7; color: #92400e; }
  .LOW { background: #e0f2fe; color: #075985; }
  .UNKNOWN { background: #f1f5f9; color: #475569; }
  .warn { background: #fffbeb; border: 1px solid #fcd34d; color: #92400e; padding: 10px 14px; border-radius: 8px; margin: 12px 0; font-size: 13px; }
  .foot { margin-top: 28px; font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>SupplyShield Security Assessment</h1>
  <div class="muted">Project: <strong>{{.Project.Name}}</strong> · Scan ID: {{.Scan.ID}} · Status: {{.Scan.Status}} · Generated: {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}}</div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Risk Score</div><div class="val">{{derefFloat .Scan.RiskScore}} ({{deref .Scan.RiskGrade}})</div></div>
    <div class="kpi"><div class="lbl">Dependencies</div><div class="val">{{.Scan.Summary.TotalComponents}}</div></div>
    <div class="kpi"><div class="lbl">Critical</div><div class="val">{{.Scan.Summary.CriticalVulns}}</div></div>
    <div class="kpi"><div class="lbl">High</div><div class="val">{{.Scan.Summary.HighVulns}}</div></div>
    <div class="kpi"><div class="lbl">Medium</div><div class="val">{{.Scan.Summary.MediumVulns}}</div></div>
    <div class="kpi"><div class="lbl">Low</div><div class="val">{{.Scan.Summary.LowVulns}}</div></div>
    <div class="kpi"><div class="lbl">License Findings</div><div class="val">{{.Scan.Summary.LicenseFindings}}</div></div>
  </div>
  {{if .Scan.Warnings}}
  <div class="warn"><strong>Scan Warnings:</strong><ul>{{range .Scan.Warnings}}<li>{{.}}</li>{{end}}</ul></div>
  {{end}}
  <h2>Vulnerability Findings ({{len .Vulnerabilities}})</h2>
  {{if .Vulnerabilities}}
  <table>
    <thead><tr><th>ID</th><th>Severity</th><th>Package</th><th>Version</th><th>Fixed</th><th>Ecosystem</th><th>Status</th><th>Title</th></tr></thead>
    <tbody>
    {{range .Vulnerabilities}}
      <tr>
        <td><strong>{{.PrimaryID}}</strong></td>
        <td><span class="badge {{.Severity}}">{{.Severity}}</span></td>
        <td>{{.PackageName}}</td>
        <td>{{.InstalledVersion}}</td>
        <td>{{deref .FixedVersion}}</td>
        <td>{{.Ecosystem}}</td>
        <td>{{.TriageStatus}}</td>
        <td>{{.Title}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">No vulnerabilities were reported by the configured scanning engines for this scan.</p>
  {{end}}
  <h2>License Findings ({{len .Licenses}})</h2>
  {{if .Licenses}}
  <table>
    <thead><tr><th>Package / Source</th><th>SPDX ID</th><th>Policy Status</th><th>Detection Source</th><th>Evidence</th></tr></thead>
    <tbody>
    {{range .Licenses}}
      <tr>
        <td>{{.PackageName}} {{if .PackageVersion}}({{.PackageVersion}}){{end}}</td>
        <td>{{.SPDXID}}</td>
        <td>{{.PolicyStatus}}</td>
        <td>{{.DetectionSource}}</td>
        <td>{{deref .EvidencePath}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">No license findings were recorded for this scan.</p>
  {{end}}
  <div class="foot">Generated strictly from persisted SupplyShield scanner evidence. License policy classifications are configurable engineering guidelines and do not constitute legal advice.</div>
</div>
</body>
</html>`))

func BuildHTML(b Bundle) ([]byte, error) {
	b.GeneratedAt = time.Now().UTC()
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
