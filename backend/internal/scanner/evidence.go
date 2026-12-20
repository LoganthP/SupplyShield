package scanner

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/supplyshield/backend/internal/models"
)

var requirement = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)(?:\[[^]]+\])?\s*==\s*([a-zA-Z0-9.+_-]+)\s*(?:#.*)?$`)

// Supplement SBOM root links only where a declaration maps to one installed version.
func classify(root string, components []models.Component, edges []models.DependencyEdge) map[string]string {
	index := map[string][]int{}
	for i, c := range components {
		for _, version := range []string{"", c.Version} {
			k := pkgKey(c.Ecosystem, c.Name, version)
			index[k] = append(index[k], i)
		}
	}
	type entry struct {
		Dependencies         map[string]string
		DevDependencies      map[string]string
		OptionalDependencies map[string]string
		Version              string
		License              string
	}
	mark := func(eco, name, version, source string, direct bool, license string) {
		ids := index[pkgKey(eco, name, version)]
		if len(ids) != 1 {
			return
		}
		c := &components[ids[0]]
		if c.Metadata == nil {
			c.Metadata = map[string]any{}
		}
		if direct {
			c.IsDirect = true
			c.Metadata["direct_source"] = source
		}
		if license != "" && len(c.Licenses) == 0 {
			c.Licenses = []string{license}
			c.Metadata["license_source"] = source
		}
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name != "package.json" && name != "package-lock.json" && name != "requirements.txt" {
			return nil
		}
		info, e := d.Info()
		if e != nil || !info.Mode().IsRegular() || info.Size() > 20<<20 {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if name == "requirements.txt" {
			for _, line := range strings.Split(string(b), "\n") {
				if m := requirement.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					mark("PyPI", m[1], m[2], rel, true, "")
				}
			}
			return nil
		}
		var doc struct {
			entry
			Packages map[string]entry
		}
		if json.Unmarshal(b, &doc) != nil {
			return nil
		}
		declarations := doc.entry
		if name == "package-lock.json" {
			declarations = doc.Packages[""]
			for p, pkg := range doc.Packages {
				if i := strings.LastIndex(p, "node_modules/"); i >= 0 && pkg.Version != "" {
					mark("npm", p[i+13:], pkg.Version, rel, false, pkg.License)
				}
			}
		}
		for _, deps := range []map[string]string{declarations.Dependencies, declarations.DevDependencies, declarations.OptionalDependencies} {
			for key := range deps {
				mark("npm", key, doc.Packages["node_modules/"+key].Version, rel, true, "")
			}
		}
		return nil
	})
	children := map[string][]string{}
	for _, e := range edges {
		if e.RelationshipType == "describes" {
			continue
		}
		children[e.ParentBOMRef] = append(children[e.ParentBOMRef], e.ChildBOMRef)
	}
	parents := map[string]string{}
	depth := map[string]int{}
	var queue []string
	for _, c := range components {
		if c.IsDirect {
			depth[c.BOMRef] = 1
			queue = append(queue, c.BOMRef)
		}
	}
	for len(queue) > 0 {
		ref := queue[0]
		queue = queue[1:]
		for _, child := range children[ref] {
			if depth[child] == 0 {
				parents[child] = ref
				depth[child] = depth[ref] + 1
				queue = append(queue, child)
			}
		}
	}
	for i, c := range components {
		if n := depth[c.BOMRef]; n > 0 {
			components[i].Depth = &n
		}
	}
	return parents
}
