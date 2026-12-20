package risk

import (
	"math"
	"time"

	"github.com/supplyshield/backend/internal/models"
)

const ScoringRuleVersion = "1.1.0"

type Inputs struct {
	Findings         []FindingInput
	LicenseSummary   LicenseCounts
	MissingMetadata  int
	TotalComponents  int
	PartialCoverage  bool
	CoverageNotes    []string
	EnrichmentSource string
}

type FindingInput struct {
	Severity     string
	IsDirect     bool
	FixAvailable bool
	TriageStatus string
}

type LicenseCounts struct {
	Denied     int
	Restricted int
	Review     int
	Unknown    int
}

type Result struct {
	Score     float64        `json:"score"`
	Grade     string         `json:"grade"`
	Breakdown map[string]any `json:"breakdown"`
}

func Calculate(in Inputs, weights models.RiskWeights, policyVersion string) Result {
	if weights.MaxScore <= 0 {
		weights.MaxScore = 100
	}
	if weights.DirectVulnMultiplier <= 0 {
		weights.DirectVulnMultiplier = 1.0
	}
	if weights.UnfixedVulnMultiplier <= 0 {
		weights.UnfixedVulnMultiplier = 1.0
	}

	var vulnContribution float64
	var activeVulns, ignoredVulns int
	counts := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

	for _, f := range in.Findings {
		if f.TriageStatus == "false_positive" || f.TriageStatus == "resolved" {
			ignoredVulns++
			continue
		}
		activeVulns++
		var base float64
		switch f.Severity {
		case "CRITICAL":
			base = weights.CriticalVulnWeight
			counts["CRITICAL"]++
		case "HIGH":
			base = weights.HighVulnWeight
			counts["HIGH"]++
		case "MEDIUM":
			base = weights.MediumVulnWeight
			counts["MEDIUM"]++
		case "LOW":
			base = weights.LowVulnWeight
			counts["LOW"]++
		default:
			base = weights.LowVulnWeight
			counts["UNKNOWN"]++
		}
		mult := 1.0
		if f.IsDirect {
			mult *= weights.DirectVulnMultiplier
		}
		if !f.FixAvailable {
			mult *= weights.UnfixedVulnMultiplier
		}
		vulnContribution += base * mult
	}

	licContribution := float64(in.LicenseSummary.Denied)*weights.DeniedLicenseWeight +
		float64(in.LicenseSummary.Restricted)*weights.RestrictedLicenseWeight +
		float64(in.LicenseSummary.Unknown)*weights.UnknownLicenseWeight

	metadataContribution := float64(in.MissingMetadata) * weights.MissingMetadataWeight
	if metadataContribution > 15 {
		metadataContribution = 15
	}

	rawTotal := vulnContribution + licContribution + metadataContribution
	finalScore := math.Min(weights.MaxScore, math.Round(rawTotal*100)/100)

	grade := "A"
	switch {
	case finalScore >= 80:
		grade = "F"
	case finalScore >= 60:
		grade = "D"
	case finalScore >= 40:
		grade = "C"
	case finalScore >= 20:
		grade = "B"
	default:
		grade = "A"
	}

	explanation := "Risk score is computed deterministically from verified scanner findings, configurable license policy statuses, and metadata completeness. Higher score indicates higher exposure (0–100)."
	if in.PartialCoverage {
		explanation += " Note: one or more scanners reported partial coverage; actual risk may be higher."
	}

	return Result{
		Score: finalScore,
		Grade: grade,
		Breakdown: map[string]any{
			"rule_version":           ScoringRuleVersion,
			"policy_version":         policyVersion,
			"calculated_at":          time.Now().UTC().Format(time.RFC3339),
			"raw_total":              math.Round(rawTotal*100) / 100,
			"capped_score":           finalScore,
			"max_score":              weights.MaxScore,
			"vulnerability_points":   math.Round(vulnContribution*100) / 100,
			"license_points":         math.Round(licContribution*100) / 100,
			"metadata_points":        math.Round(metadataContribution*100) / 100,
			"active_vulnerabilities": activeVulns,
			"triage_excluded":        ignoredVulns,
			"severity_counts":        counts,
			"license_counts": map[string]int{
				"denied":     in.LicenseSummary.Denied,
				"restricted": in.LicenseSummary.Restricted,
				"review":     in.LicenseSummary.Review,
				"unknown":    in.LicenseSummary.Unknown,
			},
			"missing_metadata_count": in.MissingMetadata,
			"total_components":       in.TotalComponents,
			"partial_coverage":       in.PartialCoverage,
			"coverage_notes":         in.CoverageNotes,
			"weights":                weights,
			"enrichment_source":      in.EnrichmentSource,
			"explanation":            explanation,
		},
	}
}
