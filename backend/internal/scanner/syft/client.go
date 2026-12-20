package syft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/supplyshield/backend/internal/models"
)

type Client struct {
	BinPath string
}

func NewClient(binPath string) *Client {
	return &Client{BinPath: binPath}
}

func (c *Client) Version(ctx context.Context) string {
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, c.BinPath, "version", "-o", "text")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "unavailable"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "version:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Version:"))
		}
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return "unknown"
}

type SBOMOutput struct {
	CycloneDXBytes []byte
	SPDXBytes      []byte
	CycloneDXHash  string
	SPDXHash       string
	SpecCDX        string
	SpecSPDX       string
	ToolName       string
	ToolVersion    string
	Components     []models.Component
	Relationships  []models.DependencyEdge
	Warnings       []string
}

func (c *Client) ScanDirectory(ctx context.Context, workspaceDir, tempOutDir string) (*SBOMOutput, error) {
	cdxPath := filepath.Join(tempOutDir, "sbom.cdx.json")
	spdxPath := filepath.Join(tempOutDir, "sbom.spdx.json")
	ver := c.Version(ctx)

	args := []string{
		"scan",
		"dir:" + workspaceDir,
		"-o", "cyclonedx-json=" + cdxPath,
		"-o", "spdx-json=" + spdxPath,
		"--exclude", "**/.git/**",
		"--exclude", "**/node_modules/**",
		"--exclude", "**/.venv/**",
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.BinPath, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if len(errMsg) > 500 {
			errMsg = errMsg[:500]
		}
		return nil, fmt.Errorf("syft scan failed: %w (%s)", err, errMsg)
	}

	cdxBytes, err := os.ReadFile(cdxPath)
	if err != nil {
		return nil, fmt.Errorf("read generated CycloneDX SBOM: %w", err)
	}
	out := &SBOMOutput{
		CycloneDXBytes: cdxBytes,
		CycloneDXHash:  sha256Hex(cdxBytes),
		ToolName:       "syft",
		ToolVersion:    ver,
	}

	if spdxBytes, serr := os.ReadFile(spdxPath); serr == nil && len(spdxBytes) > 0 {
		out.SPDXBytes = spdxBytes
		out.SPDXHash = sha256Hex(spdxBytes)
		out.SpecSPDX = extractSPDXSpecVersion(spdxBytes)
	} else {
		out.Warnings = append(out.Warnings, "Syft did not emit an SPDX JSON document; CycloneDX JSON is available.")
	}

	comps, rels, spec, parseErr := ParseCycloneDX(cdxBytes, "syft")
	if parseErr != nil {
		out.Warnings = append(out.Warnings, "Could not parse CycloneDX components cleanly: "+parseErr.Error())
	} else {
		out.Components = comps
		out.Relationships = rels
		out.SpecCDX = spec
	}
	return out, nil
}

func ParseCycloneDX(data []byte, sourceScanner string) ([]models.Component, []models.DependencyEdge, string, error) {
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				BOMRef string `json:"bom-ref"`
				Name   string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BOMRef   string `json:"bom-ref"`
			Type     string `json:"type"`
			Name     string `json:"name"`
			Group    string `json:"group"`
			Version  string `json:"version"`
			PURL     string `json:"purl"`
			Supplier struct {
				Name string `json:"name"`
			} `json:"supplier"`
			Hashes []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
				Expression string `json:"expression"`
			} `json:"licenses"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}

	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, "", err
	}

	seenRef := make(map[string]bool)
	comps := make([]models.Component, 0, len(doc.Components))
	for i, c := range doc.Components {
		ref := c.BOMRef
		if ref == "" {
			if c.PURL != "" {
				ref = c.PURL
			} else {
				ref = fmt.Sprintf("comp-%d-%s@%s", i, c.Name, c.Version)
			}
		}
		if seenRef[ref] {
			continue
		}
		seenRef[ref] = true

		name := c.Name
		if c.Group != "" && !strings.HasPrefix(name, c.Group+"/") {
			if strings.HasPrefix(c.PURL, "pkg:npm/") && strings.HasPrefix(c.Group, "@") {
				name = c.Group + "/" + c.Name
			} else if strings.HasPrefix(c.PURL, "pkg:maven/") {
				name = c.Group + ":" + c.Name
			}
		}

		hashes := make(map[string]string)
		for _, h := range c.Hashes {
			if h.Alg != "" && h.Content != "" {
				hashes[h.Alg] = h.Content
			}
		}

		var lics []string
		for _, l := range c.Licenses {
			if l.Expression != "" {
				lics = appendUnique(lics, l.Expression)
			} else if l.License.ID != "" {
				lics = appendUnique(lics, l.License.ID)
			} else if l.License.Name != "" {
				lics = appendUnique(lics, l.License.Name)
			}
		}

		var manifestPath *string
		meta := make(map[string]any)
		for _, prop := range c.Properties {
			if prop.Name == "syft:location:0:path" && prop.Value != "" {
				v := strings.TrimPrefix(prop.Value, "/")
				manifestPath = &v
			}
			if prop.Name == "syft:package:language" || prop.Name == "syft:package:foundBy" {
				meta[prop.Name] = prop.Value
			}
		}

		var purlPtr, supplierPtr *string
		if c.PURL != "" {
			p := c.PURL
			purlPtr = &p
		}
		if c.Supplier.Name != "" {
			s := c.Supplier.Name
			supplierPtr = &s
		}

		eco := ecosystemFromPURL(c.PURL)
		compType := c.Type
		if compType == "" {
			compType = "library"
		}

		comps = append(comps, models.Component{
			BOMRef:        ref,
			Name:          name,
			Version:       c.Version,
			Ecosystem:     eco,
			PURL:          purlPtr,
			ComponentType: compType,
			Supplier:      supplierPtr,
			Hashes:        hashes,
			Licenses:      lics,
			ManifestPath:  manifestPath,
			SourceScanner: sourceScanner,
			Metadata:      meta,
		})
	}

	rootRef := doc.Metadata.Component.BOMRef
	directRefs := make(map[string]bool)
	var edges []models.DependencyEdge
	edgeSeen := make(map[string]bool)

	for _, d := range doc.Dependencies {
		for _, child := range d.DependsOn {
			if rootRef != "" && d.Ref == rootRef {
				directRefs[child] = true
			}
			key := d.Ref + "->" + child
			if !edgeSeen[key] {
				edgeSeen[key] = true
				edges = append(edges, models.DependencyEdge{
					ParentBOMRef:     d.Ref,
					ChildBOMRef:      child,
					RelationshipType: "depends_on",
					SourceScanner:    sourceScanner,
				})
			}
		}
	}

	// Mark directness and BFS depth when root dependency edges are present
	if len(directRefs) > 0 {
		adj := make(map[string][]string)
		for _, e := range edges {
			adj[e.ParentBOMRef] = append(adj[e.ParentBOMRef], e.ChildBOMRef)
		}
		depths := make(map[string]int)
		queue := make([]string, 0, len(directRefs))
		for ref := range directRefs {
			depths[ref] = 1
			queue = append(queue, ref)
		}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			for _, next := range adj[curr] {
				if _, ok := depths[next]; !ok {
					depths[next] = depths[curr] + 1
					queue = append(queue, next)
				}
			}
		}
		for i := range comps {
			if directRefs[comps[i].BOMRef] {
				comps[i].IsDirect = true
			}
			if d, ok := depths[comps[i].BOMRef]; ok {
				dd := d
				comps[i].Depth = &dd
			}
		}
	}

	return comps, edges, doc.SpecVersion, nil
}

func ParseSPDX(data []byte, sourceScanner string) ([]models.Component, []models.DependencyEdge, string, error) {
	var doc struct {
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct {
			SPDXID           string `json:"SPDXID"`
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			Supplier         string `json:"supplier"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Checksums        []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			SPDXElementID      string `json:"spdxElementId"`
			RelationshipType   string `json:"relationshipType"`
			RelatedSPDXElement string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}

	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, "", err
	}

	comps := make([]models.Component, 0, len(doc.Packages))
	for i, p := range doc.Packages {
		ref := p.SPDXID
		if ref == "" {
			ref = fmt.Sprintf("SPDXRef-%d", i)
		}
		var purl string
		for _, er := range p.ExternalRefs {
			if strings.EqualFold(er.ReferenceType, "purl") && er.ReferenceLocator != "" {
				purl = er.ReferenceLocator
				break
			}
		}
		hashes := make(map[string]string)
		for _, cs := range p.Checksums {
			if cs.Algorithm != "" && cs.ChecksumValue != "" {
				hashes[cs.Algorithm] = cs.ChecksumValue
			}
		}
		var lics []string
		for _, l := range []string{p.LicenseConcluded, p.LicenseDeclared} {
			if l != "" && !strings.EqualFold(l, "NOASSERTION") && !strings.EqualFold(l, "NONE") {
				lics = appendUnique(lics, l)
			}
		}
		var purlPtr, supplierPtr *string
		if purl != "" {
			pp := purl
			purlPtr = &pp
		}
		if p.Supplier != "" && !strings.EqualFold(p.Supplier, "NOASSERTION") {
			sp := p.Supplier
			supplierPtr = &sp
		}
		comps = append(comps, models.Component{
			BOMRef:        ref,
			Name:          p.Name,
			Version:       p.VersionInfo,
			Ecosystem:     ecosystemFromPURL(purl),
			PURL:          purlPtr,
			ComponentType: "library",
			Supplier:      supplierPtr,
			Hashes:        hashes,
			Licenses:      lics,
			SourceScanner: sourceScanner,
			Metadata:      map[string]any{},
		})
	}

	roots := map[string]bool{}
	for _, r := range doc.Relationships {
		if r.RelationshipType == "DESCRIBES" {
			roots[r.RelatedSPDXElement] = true
		}
	}
	if len(roots) == 1 {
		direct := map[string]bool{}
		for _, r := range doc.Relationships {
			if roots[r.SPDXElementID] && r.RelationshipType == "DEPENDS_ON" {
				direct[r.RelatedSPDXElement] = true
			}
		}
		for i, c := range comps {
			if direct[c.BOMRef] {
				comps[i].IsDirect = true
			}
		}
	}
	var edges []models.DependencyEdge
	for _, r := range doc.Relationships {
		if r.RelationshipType == "DEPENDS_ON" || r.RelationshipType == "DESCRIBES" {
			edges = append(edges, models.DependencyEdge{
				ParentBOMRef:     r.SPDXElementID,
				ChildBOMRef:      r.RelatedSPDXElement,
				RelationshipType: strings.ToLower(r.RelationshipType),
				SourceScanner:    sourceScanner,
			})
		}
	}
	return comps, edges, doc.SPDXVersion, nil
}

func ecosystemFromPURL(purl string) string {
	low := strings.ToLower(purl)
	switch {
	case strings.HasPrefix(low, "pkg:npm/"):
		return "npm"
	case strings.HasPrefix(low, "pkg:pypi/"):
		return "PyPI"
	case strings.HasPrefix(low, "pkg:golang/"):
		return "Go"
	case strings.HasPrefix(low, "pkg:maven/"):
		return "Maven"
	case strings.HasPrefix(low, "pkg:cargo/"):
		return "crates.io"
	case strings.HasPrefix(low, "pkg:gem/"):
		return "RubyGems"
	case strings.HasPrefix(low, "pkg:composer/"):
		return "Packagist"
	default:
		return "unknown"
	}
}

func extractSPDXSpecVersion(data []byte) string {
	var m struct {
		SPDXVersion string `json:"spdxVersion"`
	}
	_ = json.Unmarshal(data, &m)
	return m.SPDXVersion
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
