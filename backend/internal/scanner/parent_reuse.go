package scanner

import (
	"context"
	"encoding/json"

	"github.com/supplyshield/backend/internal/models"
	"github.com/supplyshield/backend/internal/scanner/osv"
)

func (o *Orchestrator) loadParentEcosystems(ctx context.Context, parentScanID string) []models.EcosystemInfo {
	var out []models.EcosystemInfo
	rows, err := o.pool.Query(ctx, `
		SELECT name, package_manager, support_level, manifest_paths, lockfile_paths, COALESCE(notes,''), component_count
		FROM ecosystems WHERE scan_id = $1 ORDER BY name, package_manager
	`, parentScanID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e models.EcosystemInfo
		var mRaw, lRaw []byte
		if rows.Scan(&e.Name, &e.PackageManager, &e.SupportLevel, &mRaw, &lRaw, &e.Notes, &e.ComponentCount) == nil {
			_ = json.Unmarshal(mRaw, &e.ManifestPaths)
			_ = json.Unmarshal(lRaw, &e.LockfilePaths)
			out = append(out, e)
		}
	}
	return out
}

func (o *Orchestrator) loadParentInventory(ctx context.Context, newScanID, parentScanID string) ([]models.Component, []models.DependencyEdge, []models.SBOMMeta, map[string]string) {
	versions := map[string]string{}
	var verRaw []byte
	if o.pool.QueryRow(ctx, `SELECT scanner_versions FROM scans WHERE id=$1`, parentScanID).Scan(&verRaw) == nil {
		_ = json.Unmarshal(verRaw, &versions)
	}

	var comps []models.Component
	cRows, err := o.pool.Query(ctx, `
		SELECT bom_ref, name, version, ecosystem, purl, component_type, supplier,
		       hashes, licenses, is_direct, depth, is_dev, manifest_path, source_scanner, metadata
		FROM components WHERE scan_id = $1
	`, parentScanID)
	if err == nil {
		for cRows.Next() {
			var c models.Component
			var hRaw, lRaw, mRaw []byte
			if cRows.Scan(&c.BOMRef, &c.Name, &c.Version, &c.Ecosystem, &c.PURL, &c.ComponentType, &c.Supplier,
				&hRaw, &lRaw, &c.IsDirect, &c.Depth, &c.IsDev, &c.ManifestPath, &c.SourceScanner, &mRaw) == nil {
				_ = json.Unmarshal(hRaw, &c.Hashes)
				_ = json.Unmarshal(lRaw, &c.Licenses)
				_ = json.Unmarshal(mRaw, &c.Metadata)
				if c.Hashes == nil {
					c.Hashes = map[string]string{}
				}
				if c.Licenses == nil {
					c.Licenses = []string{}
				}
				if c.Metadata == nil {
					c.Metadata = map[string]any{}
				}
				comps = append(comps, c)
			}
		}
		cRows.Close()
	}

	var edges []models.DependencyEdge
	eRows, err := o.pool.Query(ctx, `
		SELECT parent_bom_ref, child_bom_ref, relationship_type, source_scanner
		FROM dependency_relationships WHERE scan_id = $1
	`, parentScanID)
	if err == nil {
		for eRows.Next() {
			var e models.DependencyEdge
			if eRows.Scan(&e.ParentBOMRef, &e.ChildBOMRef, &e.RelationshipType, &e.SourceScanner) == nil {
				edges = append(edges, e)
			}
		}
		eRows.Close()
	}

	// Copy parent SBOM metadata references (reusing the same immutable artifact files)
	var sboms []models.SBOMMeta
	sRows, err := o.pool.Query(ctx, `
		SELECT format, spec_version, tool_name, tool_version, component_count, relationship_count,
		       content_hash, size_bytes, artifact_path, validation_status, validation_notes
		FROM sboms WHERE scan_id = $1
	`, parentScanID)
	if err == nil {
		for sRows.Next() {
			var m models.SBOMMeta
			var relPath string
			var nRaw []byte
			if sRows.Scan(&m.Format, &m.SpecVersion, &m.ToolName, &m.ToolVersion, &m.ComponentCount,
				&m.RelationshipCount, &m.ContentHash, &m.SizeBytes, &relPath, &m.ValidationStatus, &nRaw) == nil {
				m.ScanID = newScanID
				_ = json.Unmarshal(nRaw, &m.ValidationNotes)
				o.insertSBOMRecord(ctx, m, relPath)
				sboms = append(sboms, m)
			}
		}
		sRows.Close()
	}
	return comps, edges, sboms, versions
}

func (o *Orchestrator) loadParentOSVResult(ctx context.Context, parentScanID string) *osv.ScanResult {
	data, err := o.store.ReadArtifact("scans/" + parentScanID + "/osv-matches.json")
	if err != nil {
		return nil
	}
	var res osv.ScanResult
	if json.Unmarshal(data, &res) != nil {
		return nil
	}
	return &res
}
