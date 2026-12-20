package scancode

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// FilterRuleVersion participates in the cache config hash so changing filter rules invalidates cached results.
const FilterRuleVersion = "filter-v2"

type FileClassification struct {
	AbsPath  string
	RelPath  string
	Size     int64
	SHA256   string
	Priority int // 0 = license/notice/legal, 1 = manifest/lockfile, 2 = source/doc
	Skip     bool
	Reason   string
}

type Inventory struct {
	TotalDiscovered int
	Eligible        []FileClassification
	SkippedCount    int
	SkippedByReason map[string]int
}

var (
	skipDirNames = map[string]bool{
		".git":          true,
		".hg":           true,
		".svn":          true,
		".cache":        true,
		"__pycache__":   true,
		".pytest_cache": true,
		".mypy_cache":   true,
		".ruff_cache":   true,
		".tox":          true,
		".nox":          true,
		".venv":         true,
		"venv":          true,
		".next":         true,
		".nuxt":         true,
		".turbo":        true,
		".parcel-cache": true,
		".gradle":       true,
		"coverage":      true,
		"htmlcov":       true,
		"tmp":           true,
		"temp":          true,
	}

	binaryOrMediaExts = map[string]string{
		".pt":          "ml_model_binary",
		".pth":         "ml_model_binary",
		".ckpt":        "ml_model_binary",
		".safetensors": "ml_model_binary",
		".onnx":        "ml_model_binary",
		".h5":          "ml_model_binary",
		".hdf5":        "ml_model_binary",
		".pkl":         "ml_model_binary",
		".pickle":      "ml_model_binary",
		".joblib":      "ml_model_binary",
		".npy":         "ml_model_binary",
		".npz":         "ml_model_binary",
		".fits":        "scientific_binary",
		".parquet":     "data_binary",
		".arrow":       "data_binary",
		".feather":     "data_binary",
		".bin":         "binary_asset",
		".dat":         "binary_asset",
		".db":          "database_binary",
		".sqlite":      "database_binary",
		".sqlite3":     "database_binary",
		".so":          "compiled_binary",
		".dll":         "compiled_binary",
		".dylib":       "compiled_binary",
		".exe":         "compiled_binary",
		".o":           "compiled_binary",
		".a":           "compiled_binary",
		".pyc":         "compiled_bytecode",
		".pyo":         "compiled_bytecode",
		".class":       "compiled_bytecode",
		".wasm":        "compiled_binary",
		".png":         "media_image",
		".jpg":         "media_image",
		".jpeg":        "media_image",
		".gif":         "media_image",
		".webp":        "media_image",
		".bmp":         "media_image",
		".ico":         "media_image",
		".tif":         "media_image",
		".tiff":        "media_image",
		".avif":        "media_image",
		".mp3":         "media_av",
		".mp4":         "media_av",
		".mov":         "media_av",
		".avi":         "media_av",
		".mkv":         "media_av",
		".wav":         "media_av",
		".flac":        "media_av",
		".ogg":         "media_av",
		".webm":        "media_av",
		".woff":        "font_asset",
		".woff2":       "font_asset",
		".ttf":         "font_asset",
		".otf":         "font_asset",
		".eot":         "font_asset",
		".pdf":         "document_binary",
		".zip":         "nested_archive",
		".tar":         "nested_archive",
		".gz":          "nested_archive",
		".tgz":         "nested_archive",
		".bz2":         "nested_archive",
		".xz":          "nested_archive",
		".7z":          "nested_archive",
		".rar":         "nested_archive",
		".whl":         "nested_archive",
		".egg":         "nested_archive",
		".jar":         "nested_archive",
		".war":         "nested_archive",
	}

	manifestFiles = map[string]bool{
		"package.json":          true,
		"package-lock.json":     true,
		"npm-shrinkwrap.json":   true,
		"yarn.lock":             true,
		"pnpm-lock.yaml":        true,
		"pyproject.toml":        true,
		"poetry.lock":           true,
		"uv.lock":               true,
		"pipfile":               true,
		"pipfile.lock":          true,
		"requirements.txt":      true,
		"requirements-dev.txt":  true,
		"requirements-prod.txt": true,
		"setup.py":              true,
		"setup.cfg":             true,
		"go.mod":                true,
		"go.sum":                true,
		"pom.xml":               true,
		"build.gradle":          true,
		"build.gradle.kts":      true,
		"gradle.lockfile":       true,
		"cargo.toml":            true,
		"cargo.lock":            true,
		"gemfile":               true,
		"gemfile.lock":          true,
		"composer.json":         true,
		"composer.lock":         true,
	}

	hexHashJSONRe = regexp.MustCompile(`^[0-9a-f]{32,64}\.json$`)
)

func isLegalEvidenceFile(baseLower string) bool {
	return strings.HasPrefix(baseLower, "license") ||
		strings.HasPrefix(baseLower, "licence") ||
		strings.HasPrefix(baseLower, "copying") ||
		strings.HasPrefix(baseLower, "notice") ||
		strings.HasPrefix(baseLower, "copyright") ||
		strings.HasPrefix(baseLower, "patents") ||
		strings.HasPrefix(baseLower, "third_party") ||
		strings.HasPrefix(baseLower, "third-party") ||
		strings.HasPrefix(baseLower, "authors")
}

func isGeneratedDataJSON(relLower, baseLower string) bool {
	if !strings.HasSuffix(baseLower, ".json") {
		return false
	}
	if manifestFiles[baseLower] || baseLower == "tsconfig.json" || baseLower == "manifest.json" || baseLower == "metadata.json" {
		return false
	}
	if strings.Contains(relLower, "/static_data/responses/") ||
		strings.Contains(relLower, "static_data/responses/") ||
		strings.Contains(relLower, "/node_modules/.cache/") ||
		strings.Contains(relLower, "/.cache/") {
		return true
	}
	if hexHashJSONRe.MatchString(baseLower) {
		return true
	}
	return false
}

func hasNullBytePrefix(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return true
		}
	}
	return false
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ClassifyWorkspace enumerates every file once and separates high-value license/source files
// from irrelevant binaries, media, caches, ML weights, nested archives, and generated blobs.
// LICENSE, COPYING, NOTICE, COPYRIGHT, manifests, lockfiles, and vendored license evidence are NEVER excluded.
func ClassifyWorkspace(root string, maxFileBytes int64) (*Inventory, error) {
	if maxFileBytes <= 0 {
		maxFileBytes = 2 * 1024 * 1024
	}
	legalMaxBytes := int64(10 * 1024 * 1024)

	inv := &Inventory{
		SkippedByReason: make(map[string]int),
	}

	skip := func(reason string) {
		inv.SkippedCount++
		inv.SkippedByReason[reason]++
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// Never skip vendored directories wholesale (they can carry LICENSE/COPYING/NOTICE files).
			// Skip only VCS/build cache directories safely.
			name := strings.ToLower(d.Name())
			if path != root && (name == ".git" || name == ".hg" || name == ".svn" || name == "__pycache__" || name == ".pytest_cache" || name == ".mypy_cache" || name == ".ruff_cache") {
				return filepath.SkipDir
			}
			return nil
		}

		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}

		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		relLower := strings.ToLower(relSlash)
		baseLower := strings.ToLower(d.Name())
		inv.TotalDiscovered++

		// Always keep legal evidence files (even inside node_modules/vendor/cache!)
		if isLegalEvidenceFile(baseLower) {
			if info.Size() > legalMaxBytes {
				skip("oversized_legal_file")
				return nil
			}
			sum, herr := sha256File(path)
			if herr != nil {
				skip("unreadable")
				return nil
			}
			inv.Eligible = append(inv.Eligible, FileClassification{
				AbsPath:  path,
				RelPath:  relSlash,
				Size:     info.Size(),
				SHA256:   sum,
				Priority: 0,
			})
			return nil
		}

		// Skip files inside irrelevant cache/coverage/temp/build-cache directories
		parts := strings.Split(relLower, "/")
		for _, part := range parts[:len(parts)-1] {
			if skipDirNames[part] {
				skip("cache_or_build_dir")
				return nil
			}
		}
		// Inside node_modules, we already kept LICENSE/COPYING/NOTICE above; skip code/data churn
		for _, part := range parts[:len(parts)-1] {
			if part == "node_modules" {
				skip("node_modules_non_license")
				return nil
			}
		}

		// Always keep manifests & lockfiles
		if manifestFiles[baseLower] {
			if info.Size() > maxFileBytes {
				skip("oversized_manifest")
				return nil
			}
			sum, herr := sha256File(path)
			if herr != nil {
				skip("unreadable")
				return nil
			}
			inv.Eligible = append(inv.Eligible, FileClassification{
				AbsPath:  path,
				RelPath:  relSlash,
				Size:     info.Size(),
				SHA256:   sum,
				Priority: 1,
			})
			return nil
		}

		// Skip empty files
		if info.Size() == 0 {
			skip("empty_file")
			return nil
		}

		// Skip minified/bundled/sourcemap generated artifacts
		if strings.HasSuffix(baseLower, ".min.js") ||
			strings.HasSuffix(baseLower, ".min.css") ||
			strings.HasSuffix(baseLower, ".map") ||
			strings.HasSuffix(baseLower, ".bundle.js") ||
			strings.HasSuffix(baseLower, ".chunk.js") {
			skip("generated_bundle")
			return nil
		}

		// Skip binary, media, ML weights, fonts, and nested archives by extension
		ext := strings.ToLower(filepath.Ext(baseLower))
		if reason, ok := binaryOrMediaExts[ext]; ok {
			skip(reason)
			return nil
		}

		// Skip bulk generated static response JSON blobs
		if isGeneratedDataJSON(relLower, baseLower) {
			skip("generated_data_json")
			return nil
		}

		// Skip oversized non-manifest data files (.json > 256 KB, .csv/.jsonl > 128 KB)
		if ext == ".json" && info.Size() > 256*1024 {
			skip("large_data_json")
			return nil
		}
		if (ext == ".csv" || ext == ".jsonl" || ext == ".tsv") && info.Size() > 128*1024 {
			skip("large_data_file")
			return nil
		}

		// General file size cap for non-legal source files
		if info.Size() > maxFileBytes {
			skip("oversized_file")
			return nil
		}

		// Binary sniff for unknown/extensionless files
		if hasNullBytePrefix(path) {
			skip("binary_content_detected")
			return nil
		}

		sum, herr := sha256File(path)
		if herr != nil {
			skip("unreadable")
			return nil
		}
		inv.Eligible = append(inv.Eligible, FileClassification{
			AbsPath:  path,
			RelPath:  relSlash,
			Size:     info.Size(),
			SHA256:   sum,
			Priority: 2,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Scan LICENSE/COPYING/NOTICE files first, then manifests, then source/docs
	sort.Slice(inv.Eligible, func(i, j int) bool {
		if inv.Eligible[i].Priority != inv.Eligible[j].Priority {
			return inv.Eligible[i].Priority < inv.Eligible[j].Priority
		}
		return inv.Eligible[i].RelPath < inv.Eligible[j].RelPath
	})

	return inv, nil
}
