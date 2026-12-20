package scanner

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/supplyshield/backend/internal/models"
)

const LiteScannerVersion = "supplyshield-lite/1.0.0"

// LiteInventory holds genuine packages, relationships, and a CycloneDX 1.6 SBOM
// parsed directly from supported manifests/lockfiles without external scanner binaries.
type LiteInventory struct {
	Components     []models.Component
	Relationships  []models.DependencyEdge
	CycloneDXBytes []byte
	CycloneDXHash  string
	Warnings       []string
}

// BuildLiteInventory inspects package-lock.json, package.json, requirements.txt,
// go.mod, Cargo.lock, and poetry.lock using bounded pure-Go parsing.
func BuildLiteInventory(root string, includeDev bool) (*LiteInventory, error) {
	inv := &LiteInventory{}
	seenComp := map[string]int{}
	seenEdge := map[string]bool{}
	hasNPMLock := map[string]bool{}

	addComp := func(c models.Component) string {
		if c.Hashes == nil {
			c.Hashes = map[string]string{}
		}
		if c.Licenses == nil {
			c.Licenses = []string{}
		}
		if c.Metadata == nil {
			c.Metadata = map[string]any{}
		}
		c.SourceScanner = "supplyshield-lite"
		key := strings.ToLower(c.Ecosystem) + ":" + strings.ToLower(c.Name) + "@" + c.Version
		if idx, ok := seenComp[key]; ok {
			if len(inv.Components[idx].Licenses) == 0 && len(c.Licenses) > 0 {
				inv.Components[idx].Licenses = c.Licenses
			}
			return inv.Components[idx].BOMRef
		}
		if c.BOMRef == "" {
			if c.PURL != nil && *c.PURL != "" {
				c.BOMRef = *c.PURL
			} else {
				c.BOMRef = fmt.Sprintf("pkg:%s/%s@%s", strings.ToLower(c.Ecosystem), c.Name, c.Version)
			}
		}
		seenComp[key] = len(inv.Components)
		inv.Components = append(inv.Components, c)
		return c.BOMRef
	}

	addEdge := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		k := from + "->" + to
		if seenEdge[k] {
			return
		}
		seenEdge[k] = true
		inv.Relationships = append(inv.Relationships, models.DependencyEdge{
			ParentBOMRef:     from,
			ChildBOMRef:      to,
			RelationshipType: "depends_on",
			SourceScanner:    "supplyshield-lite",
		})
	}

	// First pass: detect directories that have package-lock.json so we prefer exact lockfile versions.
	const maxManifestReadBytes = 8 * 1024 * 1024
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		switch lower {
		case "package-lock.json":
			hasNPMLock[filepath.Dir(p)] = true
			files = append(files, p)
		case "package.json", "requirements.txt", "requirements-dev.txt", "requirements-prod.txt", "go.mod", "cargo.lock", "poetry.lock":
			files = append(files, p)
		}
		return nil
	})

	for _, fullPath := range files {
		info, err := os.Stat(fullPath)
		if err != nil || info.Size() > maxManifestReadBytes {
			continue
		}
		rel, _ := filepath.Rel(root, fullPath)
		rel = filepath.ToSlash(rel)
		lower := strings.ToLower(filepath.Base(fullPath))
		data, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}

		switch lower {
		case "package-lock.json":
			parsePackageLock(data, rel, includeDev, addComp, addEdge)
		case "package.json":
			if !hasNPMLock[filepath.Dir(fullPath)] {
				if skipped := parsePackageJSON(data, rel, includeDev, addComp); skipped > 0 {
					inv.Warnings = append(inv.Warnings, fmt.Sprintf("%s: skipped %d package(s) without exact pinned versions (add package-lock.json for full coverage).", rel, skipped))
				}
			}
		case "requirements.txt", "requirements-dev.txt", "requirements-prod.txt":
			isDev := strings.Contains(lower, "dev")
			if isDev && !includeDev {
				continue
			}
			if skipped := parseRequirementsTxt(data, rel, isDev, addComp); skipped > 0 {
				inv.Warnings = append(inv.Warnings, fmt.Sprintf("%s: skipped %d unpinned Python requirement(s).", rel, skipped))
			}
		case "go.mod":
			parseGoMod(data, rel, addComp)
		case "cargo.lock":
			parseTOMLLock(data, rel, "cargo", addComp)
		case "poetry.lock":
			parseTOMLLock(data, rel, "pypi", addComp)
		}
	}

	cdx, err := buildLiteCycloneDX(inv.Components, inv.Relationships)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cdx)
	inv.CycloneDXBytes = cdx
	inv.CycloneDXHash = hex.EncodeToString(sum[:])
	return inv, nil
}

func makePURL(eco, name, version string) string {
	switch strings.ToLower(eco) {
	case "npm":
		if strings.HasPrefix(name, "@") {
			parts := strings.SplitN(name, "/", 2)
			if len(parts) == 2 {
				return fmt.Sprintf("pkg:npm/%s/%s@%s", url.PathEscape(parts[0]), parts[1], version)
			}
		}
		return fmt.Sprintf("pkg:npm/%s@%s", name, version)
	case "pypi":
		return fmt.Sprintf("pkg:pypi/%s@%s", strings.ToLower(strings.ReplaceAll(name, "_", "-")), version)
	case "go":
		return fmt.Sprintf("pkg:golang/%s@%s", name, version)
	case "cargo":
		return fmt.Sprintf("pkg:cargo/%s@%s", name, version)
	default:
		return fmt.Sprintf("pkg:%s/%s@%s", strings.ToLower(eco), name, version)
	}
}

func parsePackageLock(data []byte, rel string, includeDev bool, addComp func(models.Component) string, addEdge func(string, string)) {
	var lock struct {
		Packages map[string]struct {
			Name         string            `json:"name"`
			Version      string            `json:"version"`
			License      any               `json:"license"`
			Dev          bool              `json:"dev"`
			Dependencies map[string]string `json:"dependencies"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version  string            `json:"version"`
			Dev      bool              `json:"dev"`
			Requires map[string]string `json:"requires"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return
	}
	rootRef := "manifest:" + rel
	nameToRef := map[string]string{}

	if len(lock.Packages) > 0 {
		rootDeps := map[string]bool{}
		if rootPkg, ok := lock.Packages[""]; ok {
			for d := range rootPkg.Dependencies {
				rootDeps[d] = true
			}
		}
		for pkgPath, p := range lock.Packages {
			if pkgPath == "" || p.Version == "" {
				continue
			}
			if p.Dev && !includeDev {
				continue
			}
			name := p.Name
			if name == "" {
				if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
					name = pkgPath[idx+len("node_modules/"):]
				} else {
					name = pkgPath
				}
			}
			purl := makePURL("npm", name, p.Version)
			mp := rel
			var licenses []string
			if lic, ok := p.License.(string); ok && strings.TrimSpace(lic) != "" {
				licenses = []string{strings.TrimSpace(lic)}
			}
			ref := addComp(models.Component{
				Name:          name,
				Version:       p.Version,
				Ecosystem:     "npm",
				PURL:          &purl,
				ComponentType: "library",
				Licenses:      licenses,
				IsDirect:      rootDeps[name],
				IsDev:         p.Dev,
				ManifestPath:  &mp,
				Metadata:      map[string]any{"lockfile_path": pkgPath},
			})
			nameToRef[name] = ref
			if rootDeps[name] {
				addEdge(rootRef, ref)
			}
		}
		for pkgPath, p := range lock.Packages {
			if pkgPath == "" || len(p.Dependencies) == 0 {
				continue
			}
			name := p.Name
			if name == "" {
				if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
					name = pkgPath[idx+len("node_modules/"):]
				}
			}
			parentRef := nameToRef[name]
			for dep := range p.Dependencies {
				if childRef, ok := nameToRef[dep]; ok {
					addEdge(parentRef, childRef)
				}
			}
		}
		return
	}

	// Fallback for lockfileVersion 1
	for name, d := range lock.Dependencies {
		if d.Version == "" || (d.Dev && !includeDev) {
			continue
		}
		purl := makePURL("npm", name, d.Version)
		mp := rel
		ref := addComp(models.Component{
			Name:          name,
			Version:       d.Version,
			Ecosystem:     "npm",
			PURL:          &purl,
			ComponentType: "library",
			IsDev:         d.Dev,
			ManifestPath:  &mp,
		})
		nameToRef[name] = ref
	}
	for name, d := range lock.Dependencies {
		parentRef := nameToRef[name]
		for req := range d.Requires {
			if childRef, ok := nameToRef[req]; ok {
				addEdge(parentRef, childRef)
			}
		}
	}
}

var exactSemverRe = regexp.MustCompile(`^[vV]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)$`)

func parsePackageJSON(data []byte, rel string, includeDev bool, addComp func(models.Component) string) int {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return 0
	}
	skipped := 0
	process := func(deps map[string]string, isDev bool) {
		for name, rawVer := range deps {
			clean := strings.TrimSpace(rawVer)
			clean = strings.TrimLeft(clean, "^~=")
			m := exactSemverRe.FindStringSubmatch(clean)
			if len(m) < 2 {
				skipped++
				continue
			}
			ver := m[1]
			purl := makePURL("npm", name, ver)
			mp := rel
			addComp(models.Component{
				Name:          name,
				Version:       ver,
				Ecosystem:     "npm",
				PURL:          &purl,
				ComponentType: "library",
				IsDirect:      true,
				IsDev:         isDev,
				ManifestPath:  &mp,
			})
		}
	}
	process(pkg.Dependencies, false)
	if includeDev {
		process(pkg.DevDependencies, true)
	}
	return skipped
}

var reqPinRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+\-]+)`)

func parseRequirementsTxt(data []byte, rel string, isDev bool, addComp func(models.Component) string) int {
	skipped := 0
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		m := reqPinRe.FindStringSubmatch(line)
		if len(m) < 3 {
			skipped++
			continue
		}
		name, ver := m[1], m[2]
		purl := makePURL("pypi", name, ver)
		mp := rel
		addComp(models.Component{
			Name:          name,
			Version:       ver,
			Ecosystem:     "PyPI",
			PURL:          &purl,
			ComponentType: "library",
			IsDirect:      true,
			IsDev:         isDev,
			ManifestPath:  &mp,
		})
	}
	return skipped
}

func parseGoMod(data []byte, rel string, addComp func(models.Component) string) {
	inRequire := false
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "//") {
			continue
		}
		isIndirect := strings.Contains(raw, "// indirect")
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") && !strings.Contains(line, "(") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		modPath, ver := fields[0], fields[1]
		purl := makePURL("go", modPath, ver)
		mp := rel
		addComp(models.Component{
			Name:          modPath,
			Version:       ver,
			Ecosystem:     "Go",
			PURL:          &purl,
			ComponentType: "library",
			IsDirect:      !isIndirect,
			ManifestPath:  &mp,
		})
	}
}

func parseTOMLLock(data []byte, rel, eco string, addComp func(models.Component) string) {
	ecoLabel := "Cargo"
	if eco == "pypi" {
		ecoLabel = "PyPI"
	}
	var curName, curVer string
	flush := func() {
		if curName != "" && curVer != "" {
			purl := makePURL(eco, curName, curVer)
			mp := rel
			addComp(models.Component{
				Name:          curName,
				Version:       curVer,
				Ecosystem:     ecoLabel,
				PURL:          &purl,
				ComponentType: "library",
				ManifestPath:  &mp,
			})
		}
		curName, curVer = "", ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "name = ") {
			curName = strings.Trim(strings.TrimPrefix(line, "name = "), `"`)
		} else if strings.HasPrefix(line, "version = ") {
			curVer = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
	}
	flush()
}

func buildLiteCycloneDX(comps []models.Component, edges []models.DependencyEdge) ([]byte, error) {
	type cdxLic struct {
		License struct {
			ID string `json:"id"`
		} `json:"license"`
	}
	type cdxComp struct {
		BOMRef   string   `json:"bom-ref"`
		Type     string   `json:"type"`
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		PURL     string   `json:"purl,omitempty"`
		Licenses []cdxLic `json:"licenses,omitempty"`
	}
	type cdxDep struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
	}
	outComps := make([]cdxComp, 0, len(comps))
	for _, c := range comps {
		purl := ""
		if c.PURL != nil {
			purl = *c.PURL
		}
		var lics []cdxLic
		for _, l := range c.Licenses {
			var cl cdxLic
			cl.License.ID = l
			lics = append(lics, cl)
		}
		outComps = append(outComps, cdxComp{
			BOMRef:   c.BOMRef,
			Type:     "library",
			Name:     c.Name,
			Version:  c.Version,
			PURL:     purl,
			Licenses: lics,
		})
	}
	depMap := map[string][]string{}
	for _, e := range edges {
		depMap[e.ParentBOMRef] = append(depMap[e.ParentBOMRef], e.ChildBOMRef)
	}
	var outDeps []cdxDep
	for ref, children := range depMap {
		outDeps = append(outDeps, cdxDep{Ref: ref, DependsOn: children})
	}
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid.NewString(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": map[string]any{
				"components": []map[string]string{
					{"type": "application", "name": "supplyshield-lite", "version": "1.0.0"},
				},
			},
		},
		"components":   outComps,
		"dependencies": outDeps,
	}
	return json.MarshalIndent(doc, "", "  ")
}
