package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildLiteInventory(t *testing.T) {
	dir := t.TempDir()
	lockJSON := `{
		"name": "demo",
		"lockfileVersion": 3,
		"packages": {
			"": { "dependencies": { "lodash": "^4.17.15" } },
			"node_modules/lodash": { "version": "4.17.15", "license": "MIT" },
			"node_modules/minimist": { "version": "1.2.5", "dev": true }
		}
	}`
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockJSON), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.25.1\n# comment\nflask>=2.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/sync v0.10.0 // indirect\n)\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\n"), 0o600)

	inv, err := BuildLiteInventory(dir, true)
	if err != nil {
		t.Fatalf("BuildLiteInventory: %v", err)
	}
	if len(inv.Components) != 6 {
		t.Fatalf("expected 6 components, got %d: %+v", len(inv.Components), inv.Components)
	}
	if len(inv.Relationships) == 0 {
		t.Fatal("expected at least 1 real dependency edge from package-lock.json")
	}
	if len(inv.Warnings) == 0 {
		t.Fatal("expected warning for unpinned flask>=2.0")
	}
	var doc map[string]any
	if err := json.Unmarshal(inv.CycloneDXBytes, &doc); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("unexpected bomFormat: %v", doc["bomFormat"])
	}

	// Verify includeDev=false excludes dev dependencies
	invNoDev, err := BuildLiteInventory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range invNoDev.Components {
		if c.Name == "minimist" {
			t.Fatal("expected dev dependency minimist to be excluded when includeDev=false")
		}
	}
}
