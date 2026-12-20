package tests

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/supplyshield/backend/internal/models"
	"github.com/supplyshield/backend/internal/policies"
	"github.com/supplyshield/backend/internal/risk"
	"github.com/supplyshield/backend/internal/scanner"
	"github.com/supplyshield/backend/internal/scanner/osv"
)

func TestParseGitHubURL(t *testing.T) {
	valid := []string{
		"https://github.com/anchore/syft",
		"https://github.com/google/osv-scanner.git",
		"https://github.com/owner/repo/",
	}
	for _, u := range valid {
		ref, err := scanner.ParseGitHubURL(u)
		if err != nil {
			t.Fatalf("expected valid URL %q, got error: %v", u, err)
		}
		if ref.Provider != "github" || ref.Owner == "" || ref.Repo == "" {
			t.Fatalf("unexpected parsed ref: %+v", ref)
		}
	}

	invalid := []string{
		"",
		"http://github.com/owner/repo",
		"https://user:pass@github.com/owner/repo",
		"https://github.com:8443/owner/repo",
		"https://evil.com/owner/repo",
		"https://127.0.0.1/owner/repo",
		"https://github.com/owner/repo?token=abc",
		"https://github.com/owner/../admin",
		"https://github.com/onlyowner",
	}
	for _, u := range invalid {
		if _, err := scanner.ParseGitHubURL(u); err == nil {
			t.Fatalf("expected error for invalid URL %q, got nil", u)
		}
	}
}

func TestExtractZipSafely_BlocksTraversalAndSymlinks(t *testing.T) {
	tmp := t.TempDir()

	// 1. Valid zip
	goodZip := filepath.Join(tmp, "good.zip")
	createTestZip(t, goodZip, []zipEntry{
		{name: "project/package.json", content: `{"name":"demo"}`},
	})
	dest1 := filepath.Join(tmp, "out1")
	files, _, err := scanner.ExtractZipSafely(goodZip, dest1, scanner.ArchiveLimits{})
	if err != nil || files != 1 {
		t.Fatalf("expected 1 extracted file, got files=%d err=%v", files, err)
	}

	// 2. Path traversal zip
	evilZip := filepath.Join(tmp, "evil.zip")
	createTestZip(t, evilZip, []zipEntry{
		{name: "../../etc/passwd", content: "bad"},
	})
	dest2 := filepath.Join(tmp, "out2")
	if _, _, err := scanner.ExtractZipSafely(evilZip, dest2, scanner.ArchiveLimits{}); err == nil {
		t.Fatal("expected path traversal zip to be rejected")
	}

	// 3. Symlink zip
	symZip := filepath.Join(tmp, "sym.zip")
	createTestZip(t, symZip, []zipEntry{
		{name: "link", content: "/etc/passwd", symlink: true},
	})
	dest3 := filepath.Join(tmp, "out3")
	if _, _, err := scanner.ExtractZipSafely(symZip, dest3, scanner.ArchiveLimits{}); err == nil {
		t.Fatal("expected symlink zip entry to be rejected")
	}
}

func TestDetectAndValidateSBOM(t *testing.T) {
	cdx := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	info, err := scanner.DetectAndValidateSBOM(cdx)
	if err != nil || info.Format != "cyclonedx-json" || info.SpecVersion != "1.5" {
		t.Fatalf("unexpected CycloneDX result: %+v err=%v", info, err)
	}

	spdx := []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`)
	info, err = scanner.DetectAndValidateSBOM(spdx)
	if err != nil || info.Format != "spdx-json" || info.SpecVersion != "SPDX-2.3" {
		t.Fatalf("unexpected SPDX result: %+v err=%v", info, err)
	}

	if _, err := scanner.DetectAndValidateSBOM([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("expected unrecognized JSON to fail SBOM validation")
	}
}

func TestDetectEcosystems(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(`flask==2.0.0`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte(`module demo`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(``), 0o600)

	ecos, err := scanner.DetectEcosystems(dir)
	if err != nil {
		t.Fatalf("DetectEcosystems error: %v", err)
	}
	if len(ecos) < 4 {
		t.Fatalf("expected at least 4 ecosystems, got %d: %+v", len(ecos), ecos)
	}
}

func TestClassifyLicense(t *testing.T) {
	pol := models.SecurityPolicy{
		Version:            "1.0.0",
		AllowedLicenses:    []string{"MIT", "Apache-2.0", "ISC"},
		ReviewLicenses:     []string{"MPL-2.0", "LGPL-3.0-only"},
		RestrictedLicenses: []string{"GPL-3.0-only"},
		DeniedLicenses:     []string{"AGPL-3.0-only"},
	}

	cases := []struct {
		expr string
		want string
	}{
		{"MIT", "allowed"},
		{"Apache License 2.0", "allowed"},
		{"MPL-2.0", "review_required"},
		{"GPL-3.0-only", "restricted"},
		{"AGPL-3.0-only", "denied"},
		{"MIT AND AGPL-3.0-only", "denied"},
		{"MIT OR GPL-3.0-only", "allowed"},
		{"", "unknown"},
		{"Custom-Proprietary-XYZ", "unknown"},
		{"NOASSERTION", "unknown"},
	}
	for _, tc := range cases {
		got := policies.ClassifyLicense(tc.expr, pol)
		if got.PolicyStatus != tc.want {
			t.Errorf("ClassifyLicense(%q) = %q, want %q", tc.expr, got.PolicyStatus, tc.want)
		}
	}
}

func TestRiskCalculationExplainable(t *testing.T) {
	weights := models.RiskWeights{
		CriticalVulnWeight:      20,
		HighVulnWeight:          10,
		MediumVulnWeight:        4,
		LowVulnWeight:           1,
		DirectVulnMultiplier:    1.25,
		UnfixedVulnMultiplier:   1.15,
		DeniedLicenseWeight:     12,
		RestrictedLicenseWeight: 6,
		UnknownLicenseWeight:    1,
		MissingMetadataWeight:   0.5,
		MaxScore:                100,
	}

	clean := risk.Calculate(risk.Inputs{TotalComponents: 10}, weights, "1.0.0")
	if clean.Score != 0 || clean.Grade != "A" {
		t.Fatalf("expected clean score 0/A, got %v/%s", clean.Score, clean.Grade)
	}

	res := risk.Calculate(risk.Inputs{
		Findings: []risk.FindingInput{
			{Severity: "CRITICAL", IsDirect: true, FixAvailable: false, TriageStatus: "open"},
			{Severity: "HIGH", IsDirect: false, FixAvailable: true, TriageStatus: "false_positive"},
		},
		LicenseSummary:  risk.LicenseCounts{Denied: 1},
		TotalComponents: 5,
	}, weights, "1.0.0")

	// CRITICAL 20 * 1.25 * 1.15 = 28.75, false_positive excluded, denied license = 12 -> total 40.75
	if res.Score != 40.75 {
		t.Fatalf("expected deterministic risk score 40.75, got %v", res.Score)
	}
	if res.Grade != "C" {
		t.Fatalf("expected grade C, got %s", res.Grade)
	}
}

func TestOSVNormalizationHelpers(t *testing.T) {
	if got := osv.SeverityFromCVSS(9.8); got != "CRITICAL" {
		t.Fatalf("expected CRITICAL, got %s", got)
	}
	if got := osv.NormalizeSeverity("MODERATE"); got != "MEDIUM" {
		t.Fatalf("expected MEDIUM, got %s", got)
	}
	if got := osv.NormalizeEcosystem("npm"); got != "npm" {
		t.Fatalf("expected npm, got %s", got)
	}
}

type zipEntry struct {
	name    string
	content string
	symlink bool
}

func createTestZip(t *testing.T, path string, entries []zipEntry) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		if e.symlink {
			hdr.SetMode(os.ModeSymlink | 0o777)
		} else {
			hdr.SetMode(0o644)
		}
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(e.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = strings.TrimSpace("")
}
