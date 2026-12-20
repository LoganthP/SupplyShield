package scancode

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClassifyWorkspace_PreservesLegalAndSkipsNoise(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Must KEEP
	mustWrite("LICENSE", []byte("MIT License"))
	mustWrite("COPYING", []byte("GNU GPL"))
	mustWrite("NOTICE", []byte("Apache Notice"))
	mustWrite("package.json", []byte(`{"name":"demo","license":"MIT"}`))
	mustWrite("requirements.txt", []byte("flask==2.0.1"))
	mustWrite("src/app.py", []byte("# SPDX-License-Identifier: MIT\nprint('hi')\n"))
	mustWrite("vendor/lib/LICENSE.txt", []byte("BSD License"))
	mustWrite("node_modules/some-pkg/LICENSE", []byte("ISC License"))
	mustWrite("node_modules/some-pkg/NOTICE.md", []byte("Notice"))

	// Must SKIP
	mustWrite("models/weights.pt", []byte("weights"))
	mustWrite("models/model.joblib", []byte("joblib"))
	mustWrite("data/blob.bin", []byte("bin"))
	mustWrite("data/array.npz", []byte("npz"))
	mustWrite("docs/shot.png", []byte("png"))
	mustWrite("release/sample.zip", []byte("zip"))
	mustWrite("starter/data.tar.gz", []byte("tgz"))
	mustWrite("backend/static_data/responses/0009e6a3de1ab3085cef7163686d0bee032d45e1bb678bacabe3bc7a2b652b02.json", []byte(`{"ok":true}`))
	mustWrite("frontend/dist/app.min.js", []byte("minified"))
	mustWrite("node_modules/some-pkg/index.js", []byte("module.exports = 1;"))
	mustWrite("coverage/lcov.info", []byte("cov"))
	mustWrite(".cache/foo.txt", []byte("cache"))
	mustWrite("unknown.customext", []byte{0x00, 0x01, 0x02, 0x03})

	inv, err := ClassifyWorkspace(root, 2*1024*1024)
	if err != nil {
		t.Fatalf("ClassifyWorkspace failed: %v", err)
	}
	if inv.TotalDiscovered != 22 {
		t.Fatalf("expected 22 discovered files, got %d", inv.TotalDiscovered)
	}
	if len(inv.Eligible) != 9 {
		t.Fatalf("expected 9 eligible files, got %d: %+v", len(inv.Eligible), inv.Eligible)
	}
	if inv.SkippedCount != 13 {
		t.Fatalf("expected 13 skipped files, got %d (%+v)", inv.SkippedCount, inv.SkippedByReason)
	}
	// Legal files must be prioritized first (priority 0)
	if inv.Eligible[0].Priority != 0 {
		t.Fatalf("expected priority 0 legal file first, got %+v", inv.Eligible[0])
	}
}

func TestConfigHashInvalidation(t *testing.T) {
	h1 := computeConfigHash(Options{FileTimeoutSec: 15, MaxFileBytes: 2 * 1024 * 1024})
	h2 := computeConfigHash(Options{FileTimeoutSec: 30, MaxFileBytes: 2 * 1024 * 1024})
	h3 := computeConfigHash(Options{FileTimeoutSec: 15, MaxFileBytes: 4 * 1024 * 1024})
	if h1 == h2 || h1 == h3 || h2 == h3 {
		t.Fatalf("expected distinct config hashes, got h1=%s h2=%s h3=%s", h1, h2, h3)
	}
}
