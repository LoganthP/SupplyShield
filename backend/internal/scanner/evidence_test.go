package scanner

import (
	"github.com/supplyshield/backend/internal/models"
	"os"
	"path/filepath"
	"testing"
)

func TestManifestClassification(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"packages":{"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1","license":"MIT"},"node_modules/b":{"version":"2","license":"ISC"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	nodes := []models.Component{{Name: "a", Version: "1", Ecosystem: "npm", BOMRef: "a"}, {Name: "b", Version: "2", Ecosystem: "npm", BOMRef: "b"}, {Name: "c", Version: "3", Ecosystem: "npm", BOMRef: "c"}}
	edges := []models.DependencyEdge{{ParentBOMRef: "a", ChildBOMRef: "b"}, {ParentBOMRef: "b", ChildBOMRef: "a"}}
	parent := classify(root, nodes, edges)
	if !nodes[0].IsDirect || nodes[1].IsDirect || nodes[1].Depth == nil || *nodes[1].Depth != 2 || nodes[2].Depth != nil || parent["b"] != "a" || parent["a"] != "" || nodes[0].Licenses[0] != "MIT" {
		t.Fatal(nodes, parent)
	}
}
func TestInvalidInventories(t *testing.T) {
	for _, s := range []string{`{"bomFormat":"CycloneDX","specVersion":"1.5","components":{}}`, `{"spdxVersion":"SPDX-2.3","packages":[null]}`, `{"spdxVersion":"SPDX-2.3","packages":[{"name":"a","SPDXID":"x"},{"name":"b","SPDXID":"x"}]}`} {
		if _, e := DetectAndValidateSBOM([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
}
