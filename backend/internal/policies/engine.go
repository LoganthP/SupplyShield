package policies

import (
	"fmt"
	"strings"

	"github.com/supplyshield/backend/internal/models"
)

type Evaluation struct {
	SPDXID          string
	PolicyStatus    string // allowed | review_required | restricted | denied | unknown
	Category        string // permissive | weak_copyleft | strong_copyleft | proprietary | public_domain | unknown
	ConflictReason  string
	SuggestedAction string
}

// ClassifyLicense evaluates a detected license identifier or SPDX expression against a configurable policy.
// Unknown or unrecognized licenses are NEVER treated as permissive.
func ClassifyLicense(rawExpression string, policy models.SecurityPolicy) Evaluation {
	expr := strings.TrimSpace(rawExpression)
	if expr == "" || strings.EqualFold(expr, "unknown") || strings.EqualFold(expr, "none") ||
		strings.EqualFold(expr, "noassertion") || strings.EqualFold(expr, "unidentified") {
		return Evaluation{
			SPDXID:          "UNKNOWN",
			PolicyStatus:    "unknown",
			Category:        "unknown",
			ConflictReason:  "No verifiable SPDX license identifier was detected.",
			SuggestedAction: "Inspect package metadata, LICENSE files, or upstream repository manually before release.",
		}
	}

	allowed := toLowerSet(policy.AllowedLicenses)
	review := toLowerSet(policy.ReviewLicenses)
	restricted := toLowerSet(policy.RestrictedLicenses)
	denied := toLowerSet(policy.DeniedLicenses)

	// Extract individual SPDX tokens from compound expressions (e.g., "MIT OR Apache-2.0", "(ISC AND GPL-3.0-only)")
	upperExpr := strings.ToUpper(expr)
	hasAND := strings.Contains(upperExpr, " AND ")
	hasOR := strings.Contains(upperExpr, " OR ")

	var tokens []string
	if !hasAND && !hasOR {
		tokens = []string{normalizeSPDX(expr)}
	} else {
		tokens = extractSPDXTokens(expr)
	}
	if len(tokens) == 0 {
		return Evaluation{
			SPDXID:          normalizeSPDX(expr),
			PolicyStatus:    "unknown",
			Category:        "unknown",
			ConflictReason:  fmt.Sprintf("Unrecognized license expression: %q.", expr),
			SuggestedAction: "Review the full license text and confirm an SPDX identifier.",
		}
	}

	// Evaluate disjunction (OR) vs conjunction (AND) conservatively:
	// - If expression contains AND, worst status wins.
	// - If expression contains only OR, best status among recognized options can satisfy, while still noting alternatives.

	evalSingle := func(tok string) (status string, cat string) {
		low := strings.ToLower(tok)
		switch {
		case denied[low]:
			return "denied", categorize(tok)
		case restricted[low]:
			return "restricted", categorize(tok)
		case review[low]:
			return "review_required", categorize(tok)
		case allowed[low]:
			return "allowed", categorize(tok)
		default:
			return "unknown", "unknown"
		}
	}

	chosenToken := tokens[0]
	chosenStatus, chosenCat := evalSingle(chosenToken)

	if hasOR && !hasAND {
		// Pick the least restrictive option among recognized choices
		for _, tok := range tokens[1:] {
			st, cat := evalSingle(tok)
			if statusSeverity(st) < statusSeverity(chosenStatus) {
				chosenStatus = st
				chosenCat = cat
				chosenToken = tok
			}
		}
	} else {
		// Single license or AND conjunction: pick the most restrictive/concerning status
		for _, tok := range tokens[1:] {
			st, cat := evalSingle(tok)
			if statusSeverity(st) > statusSeverity(chosenStatus) {
				chosenStatus = st
				chosenCat = cat
				chosenToken = tok
			}
		}
	}

	out := Evaluation{
		SPDXID:       normalizeSPDX(chosenToken),
		PolicyStatus: chosenStatus,
		Category:     chosenCat,
	}

	switch chosenStatus {
	case "allowed":
		out.SuggestedAction = "No policy conflict under the current configurable policy."
	case "review_required":
		out.ConflictReason = fmt.Sprintf("License %s is classified as review-required under policy v%s.", out.SPDXID, policy.Version)
		out.SuggestedAction = "Confirm linking/distribution obligations with your legal or compliance reviewer."
	case "restricted":
		out.ConflictReason = fmt.Sprintf("License %s is classified as restricted (strong copyleft / policy restricted) under policy v%s.", out.SPDXID, policy.Version)
		out.SuggestedAction = "Verify whether copyleft obligations are compatible with your distribution model or evaluate an alternative dependency."
	case "denied":
		out.ConflictReason = fmt.Sprintf("License %s is classified as denied under policy v%s.", out.SPDXID, policy.Version)
		out.SuggestedAction = "Replace dependency, obtain a commercial exception, or update organizational policy if approved."
	default:
		out.ConflictReason = fmt.Sprintf("License %s is not listed in the current policy rules (treated as unknown, not permissive).", out.SPDXID)
		out.SuggestedAction = "Verify the license text and classify it explicitly in Settings > License Policy."
	}

	return out
}

func statusSeverity(status string) int {
	switch status {
	case "allowed":
		return 0
	case "unknown":
		return 1
	case "review_required":
		return 2
	case "restricted":
		return 3
	case "denied":
		return 4
	default:
		return 1
	}
}

func categorize(spdx string) string {
	up := strings.ToUpper(spdx)
	switch {
	case strings.Contains(up, "AGPL") || strings.Contains(up, "GPL") || strings.Contains(up, "SSPL"):
		if strings.Contains(up, "LGPL") {
			return "weak_copyleft"
		}
		return "strong_copyleft"
	case strings.Contains(up, "LGPL") || strings.Contains(up, "MPL") || strings.Contains(up, "EPL") || strings.Contains(up, "CDDL"):
		return "weak_copyleft"
	case strings.Contains(up, "UNLICENSE") || strings.Contains(up, "CC0") || strings.Contains(up, "0BSD"):
		return "public_domain"
	case strings.Contains(up, "BSL") || strings.Contains(up, "PROPRIETARY") || strings.Contains(up, "COMMERCIAL"):
		return "proprietary"
	case up == "MIT" || up == "MIT-0" || strings.HasPrefix(up, "APACHE") || strings.HasPrefix(up, "BSD") || up == "ISC" || up == "ZLIB" || strings.HasPrefix(up, "BLUEOAK"):
		return "permissive"
	default:
		return "unknown"
	}
}

func normalizeSPDX(s string) string {
	t := strings.TrimSpace(s)
	t = strings.Trim(t, "()")
	if t == "" {
		return "UNKNOWN"
	}
	// Map common aliases from ScanCode / npm / PyPI metadata
	switch strings.ToLower(t) {
	case "apache 2", "apache 2.0", "apache-2", "apache2", "apache license 2.0", "apache-2.0 license":
		return "Apache-2.0"
	case "mit license":
		return "MIT"
	case "bsd 2-clause", "bsd-2":
		return "BSD-2-Clause"
	case "bsd 3-clause", "bsd-3":
		return "BSD-3-Clause"
	case "gplv2", "gpl-2":
		return "GPL-2.0-only"
	case "gplv3", "gpl-3":
		return "GPL-3.0-only"
	case "agplv3", "agpl-3":
		return "AGPL-3.0-only"
	case "lgplv3", "lgpl-3":
		return "LGPL-3.0-only"
	case "isc license":
		return "ISC"
	case "mozilla public license 2.0":
		return "MPL-2.0"
	}
	return t
}

func extractSPDXTokens(expr string) []string {
	cleaned := strings.ReplaceAll(expr, "(", " ")
	cleaned = strings.ReplaceAll(cleaned, ")", " ")
	cleaned = strings.ReplaceAll(cleaned, "WITH", " ")
	fields := strings.Fields(cleaned)
	var tokens []string
	for _, f := range fields {
		up := strings.ToUpper(f)
		if up == "AND" || up == "OR" || up == "WITH" {
			continue
		}
		tok := strings.Trim(f, ",;")
		if tok != "" {
			tokens = append(tokens, normalizeSPDX(tok))
		}
	}
	return tokens
}

func toLowerSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, it := range items {
		out[strings.ToLower(strings.TrimSpace(it))] = true
	}
	return out
}
