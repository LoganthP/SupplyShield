package scanner

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/supplyshield/backend/internal/models"
)

type ecosystemKey struct {
	name string
	pm   string
}

type ecoAccumulator struct {
	support   string
	manifests map[string]bool
	lockfiles map[string]bool
	notes     string
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	"dist":         true,
	"build":        true,
	"vendor":       true,
}

func DetectEcosystems(root string) ([]models.EcosystemInfo, error) {
	found := make(map[ecosystemKey]*ecoAccumulator)

	add := func(name, pm, support, rel string, isLock bool, notes string) {
		key := ecosystemKey{name: name, pm: pm}
		acc, ok := found[key]
		if !ok {
			acc = &ecoAccumulator{
				support:   support,
				manifests: make(map[string]bool),
				lockfiles: make(map[string]bool),
				notes:     notes,
			}
			found[key] = acc
		}
		if isLock {
			acc.lockfiles[rel] = true
		} else {
			acc.manifests[rel] = true
		}
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		base := d.Name()
		lower := strings.ToLower(base)

		switch lower {
		case "package.json":
			add("javascript", "npm", "supported", rel, false, "Full manifest & lockfile support via OSV-Scanner and Syft. Include a lockfile for exact transitive versions.")
		case "package-lock.json", "npm-shrinkwrap.json":
			add("javascript", "npm", "supported", rel, true, "Lockfile detected for exact dependency graph and vulnerability analysis.")
		case "yarn.lock":
			add("javascript", "yarn", "supported", rel, true, "Yarn lockfile supported by OSV-Scanner and Syft.")
		case "pnpm-lock.yaml":
			add("javascript", "pnpm", "supported", rel, true, "pnpm lockfile supported by OSV-Scanner and Syft.")
		case "requirements.txt", "requirements-dev.txt", "requirements-prod.txt":
			add("python", "pip", "supported", rel, false, "Pinned Python requirements supported by OSV-Scanner and Syft.")
		case "pyproject.toml":
			add("python", "poetry/uv", "supported", rel, false, "Python project manifest detected; pair with poetry.lock or uv.lock for exact transitive resolution.")
		case "poetry.lock":
			add("python", "poetry", "supported", rel, true, "Poetry lockfile supported by OSV-Scanner and Syft.")
		case "uv.lock":
			add("python", "uv", "supported", rel, true, "uv lockfile supported by OSV-Scanner and Syft.")
		case "pipfile":
			add("python", "pipenv", "partial", rel, false, "Pipfile detected; Pipfile.lock is recommended for exact version matching.")
		case "pipfile.lock":
			add("python", "pipenv", "supported", rel, true, "Pipfile.lock supported by OSV-Scanner and Syft.")
		case "go.mod":
			add("go", "go-modules", "supported", rel, false, "Go modules supported by OSV-Scanner and Syft.")
		case "go.sum":
			add("go", "go-modules", "supported", rel, true, "Go module checksums detected.")
		case "pom.xml":
			add("java", "maven", "supported", rel, false, "Maven POM supported; transitive resolution without build execution may be partial.")
		case "build.gradle", "build.gradle.kts":
			add("java", "gradle", "partial", rel, false, "Gradle build file detected without executing Gradle; include gradle.lockfile for complete coverage.")
		case "gradle.lockfile":
			add("java", "gradle", "supported", rel, true, "Gradle lockfile supported by OSV-Scanner.")
		case "cargo.toml":
			add("rust", "cargo", "supported", rel, false, "Cargo manifest detected; include Cargo.lock for exact transitive resolution.")
		case "cargo.lock":
			add("rust", "cargo", "supported", rel, true, "Cargo lockfile supported by OSV-Scanner and Syft.")
		case "gemfile", "gemfile.lock":
			add("ruby", "bundler", "partial", rel, lower == "gemfile.lock", "Detected Ruby ecosystem; primary SupplyShield focus covers JS/TS, Python, Go, Java, and Rust.")
		case "composer.json", "composer.lock":
			add("php", "composer", "partial", rel, lower == "composer.lock", "Detected PHP ecosystem; primary SupplyShield focus covers JS/TS, Python, Go, Java, and Rust.")
		case "dockerfile":
			add("container", "docker", "unsupported", rel, false, "Dockerfile detected; container image layer scanning is not enabled in this MVP.")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]models.EcosystemInfo, 0, len(found))
	for k, acc := range found {
		manifests := sortedKeys(acc.manifests)
		lockfiles := sortedKeys(acc.lockfiles)
		notes := acc.notes
		if k.name == "java" && k.pm == "maven" && len(lockfiles) == 0 {
			notes = "Maven POM detected; no build scripts are executed, so transitive dependencies resolved by plugins may be incomplete."
		}
		out = append(out, models.EcosystemInfo{
			Name:           k.name,
			PackageManager: k.pm,
			SupportLevel:   acc.support,
			ManifestPaths:  manifests,
			LockfilePaths:  lockfiles,
			Notes:          notes,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].PackageManager < out[j].PackageManager
	})
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
