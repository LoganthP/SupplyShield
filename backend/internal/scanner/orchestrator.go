package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supplyshield/backend/internal/config"
	"github.com/supplyshield/backend/internal/models"
	"github.com/supplyshield/backend/internal/policies"
	"github.com/supplyshield/backend/internal/reports"
	"github.com/supplyshield/backend/internal/risk"
	"github.com/supplyshield/backend/internal/scanner/osv"
	"github.com/supplyshield/backend/internal/scanner/scancode"
	"github.com/supplyshield/backend/internal/scanner/syft"
	"github.com/supplyshield/backend/internal/storage"
)

var ErrCancelled = errors.New("scan cancelled by user")

type Orchestrator struct {
	pool     *pgxpool.Pool
	cfg      *config.Config
	store    *storage.Store
	logger   *slog.Logger
	osvCli   *osv.Client
	syftCli  *syft.Client
	scanCode *scancode.Client
}

func NewOrchestrator(pool *pgxpool.Pool, cfg *config.Config, store *storage.Store, logger *slog.Logger) *Orchestrator {
	return &Orchestrator{
		pool:     pool,
		cfg:      cfg,
		store:    store,
		logger:   logger,
		osvCli:   osv.NewClient(cfg.OSVScannerBin, cfg.OSVAPIBaseURL, cfg.OSVAPITimeout, cfg.OSVCacheTTL, pool),
		syftCli:  syft.NewClient(cfg.SyftBin),
		scanCode: scancode.NewClient(cfg.ScanCodeBin),
	}
}

func (o *Orchestrator) RunScan(ctx context.Context, scanID string) (string, error) {
	started := time.Now().UTC()

	// Load scan & source record
	var projectID, sourceType, retryScope string
	var parentScanID *string
	var optionsRaw []byte
	err := o.pool.QueryRow(ctx, `
		UPDATE scans SET started_at=$2, last_heartbeat_at=$2, error_message=NULL, status='preparing_workspace',updated_at=NOW()
 WHERE id=$1 AND status NOT IN ('completed','completed_with_warnings','cancelled') AND NOT cancel_requested
 RETURNING project_id,source_type,options,parent_scan_id,retry_scope
 `, scanID, started).Scan(&projectID, &sourceType, &optionsRaw, &parentScanID, &retryScope)
	if err != nil {
		var status string
		var cancelled bool
		if o.pool.QueryRow(ctx, `SELECT status,cancel_requested FROM scans WHERE id=$1`, scanID).Scan(&status, &cancelled) == nil {
			if status == "completed" || status == "completed_with_warnings" || status == "cancelled" {
				return status, nil
			}
			if cancelled {
				o.markCancelled(ctx, scanID, started)
				return "cancelled", ErrCancelled
			}
		}
		return "failed", fmt.Errorf("load scan %s: %w", scanID, err)
	}

	opts := models.DefaultScanOptions()
	_ = json.Unmarshal(optionsRaw, &opts)

	var repoURL, artifactPath, origFilename *string
	err = o.pool.QueryRow(ctx, `
		SELECT repository_url, artifact_path, original_filename
		FROM scan_sources WHERE scan_id = $1
	`, scanID).Scan(&repoURL, &artifactPath, &origFilename)
	if err != nil {
		return "failed", fmt.Errorf("load scan source: %w", err)
	}

	// Mark started and clear prior partial data on retry (idempotent publication)

	o.clearPriorResults(ctx, scanID)

	workspace, err := o.store.CreateWorkspace(scanID)
	if err != nil {
		o.failScan(ctx, scanID, "preparing_workspace", "Failed to allocate isolated workspace.", started)
		return "failed", err
	}
	defer o.store.CleanupWorkspace(workspace)

	srcDir := filepath.Join(workspace, "src")
	outDir := filepath.Join(workspace, "out")
	_ = os.MkdirAll(srcDir, 0o700)
	_ = os.MkdirAll(outDir, 0o700)

	var warnings []string
	scannerVersions := map[string]string{}
	addWarn := func(stage, msg string) {
		warnings = append(warnings, msg)
		o.emitEvent(ctx, scanID, stage, "warn", msg, nil)
	}

	checkCancel := func() error {
		var cancelled bool
		_ = o.pool.QueryRow(ctx, `SELECT cancel_requested FROM scans WHERE id = $1`, scanID).Scan(&cancelled)
		if cancelled || ctx.Err() != nil {
			if cancelled {
				return ErrCancelled
			}
			return ctx.Err()
		}
		return nil
	}

	// Stage 1: Preparing workspace (with per-stage timeout)
	o.setStage(ctx, scanID, "preparing_workspace", "Preparing isolated scan workspace")
	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	stageProgress := map[string]any{
		"license_stage_status": "pending",
		"retry_scope":          retryScope,
	}
	updateStageProgress := func(key string, val any) {
		stageProgress[key] = val
		spJSON, _ := json.Marshal(stageProgress)
		_, _ = o.pool.Exec(ctx, `
			UPDATE scans SET stage_progress = $1::jsonb, last_heartbeat_at = NOW(), updated_at = NOW()
			WHERE id = $2 AND status NOT IN ('completed','completed_with_warnings','failed','cancelled')
		`, string(spJSON), scanID)
	}

	prepCtx, prepCancel := context.WithTimeout(ctx, o.cfg.PrepareTimeout)
	defer prepCancel()
	_ = prepCtx

	var sbomInputPath string
	var sbomInputBytes []byte
	var sbomInputInfo *SBOMFormatInfo

	limits := ArchiveLimits{
		MaxExtractedBytes: o.cfg.MaxExtractBytes,
		MaxFiles:          o.cfg.MaxArchiveFiles,
		MaxCompRatio:      o.cfg.MaxCompRatio,
	}

	switch sourceType {
	case "github":
		if repoURL == nil || *repoURL == "" {
			err := errors.New("missing GitHub repository URL")
			o.failScan(ctx, scanID, "preparing_workspace", err.Error(), started)
			return "failed", err
		}
		ref, perr := ParseGitHubURL(*repoURL)
		if perr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", perr.Error(), started)
			return "failed", perr
		}
		o.emitEvent(ctx, scanID, "preparing_workspace", "info", fmt.Sprintf("Fetching public repository %s/%s over HTTPS (no git hooks or scripts executed)", ref.Owner, ref.Repo), nil)
		fetched, tarHash, ferr := FetchGitHubRepository(prepCtx, o.cfg.GitHubAPIBaseURL, o.cfg.GitHubToken, ref, srcDir, o.cfg.MaxUploadBytes*2, limits)
		if ferr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", "GitHub repository unavailable. Check repository access, archive limits and API availability.", started)
			return "failed", ferr
		}
		_, _ = o.pool.Exec(ctx, `UPDATE scans SET commit_sha = $1, source_ref = $2, updated_at = NOW() WHERE id = $3`, nullableStr(fetched.CommitSHA), fetched.DefaultBranch, scanID)
		_, _ = o.pool.Exec(ctx, `UPDATE scan_sources SET branch = $1, commit_sha = $2, sha256_hash = $3 WHERE scan_id = $4`, fetched.DefaultBranch, nullableStr(fetched.CommitSHA), tarHash, scanID)
		_, _ = o.pool.Exec(ctx, `UPDATE projects SET default_branch = $1, updated_at = NOW() WHERE id = $2`, fetched.DefaultBranch, projectID)
		o.emitEvent(ctx, scanID, "preparing_workspace", "info", fmt.Sprintf("Repository downloaded (branch: %s, commit: %s)", fetched.DefaultBranch, shortSHA(fetched.CommitSHA)), nil)

	case "zip":
		if artifactPath == nil || *artifactPath == "" {
			err := errors.New("missing uploaded ZIP artifact")
			o.failScan(ctx, scanID, "preparing_workspace", err.Error(), started)
			return "failed", err
		}
		fullZip, zerr := o.store.DownloadToFile(prepCtx, *artifactPath, filepath.Join(workspace, "archive.zip"))
		if zerr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", "Failed to retrieve uploaded archive from storage.", started)
			return "failed", zerr
		}
		files, bytesCount, eerr := ExtractZipSafely(fullZip, srcDir, limits)
		if eerr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", "Archive extraction rejected.", started)
			return "failed", eerr
		}
		o.emitEvent(ctx, scanID, "preparing_workspace", "info", fmt.Sprintf("Extracted %d files (%d bytes) safely with traversal and zip-bomb checks", files, bytesCount), nil)

	case "sbom":
		if artifactPath == nil || *artifactPath == "" {
			err := errors.New("missing uploaded SBOM artifact")
			o.failScan(ctx, scanID, "preparing_workspace", err.Error(), started)
			return "failed", err
		}
		data, rerr := o.store.ReadArtifact(*artifactPath)
		if rerr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", "Failed to read uploaded SBOM file", started)
			return "failed", rerr
		}
		info, verr := DetectAndValidateSBOM(data)
		if verr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", verr.Error(), started)
			return "failed", verr
		}
		sbomInputBytes = data
		sbomInputInfo = info
		ext := "sbom.cdx.json"
		if info.Format == "spdx-json" {
			ext = "sbom.spdx.json"
		}
		sbomInputPath = filepath.Join(srcDir, ext)
		if werr := os.WriteFile(sbomInputPath, data, 0o600); werr != nil {
			o.failScan(ctx, scanID, "preparing_workspace", "Failed to stage SBOM in workspace", started)
			return "failed", werr
		}
		o.emitEvent(ctx, scanID, "preparing_workspace", "info", fmt.Sprintf("Validated imported %s SBOM (%s)", info.Format, info.SpecVersion), nil)

	default:
		err := fmt.Errorf("unsupported source type: %s", sourceType)
		o.failScan(ctx, scanID, "preparing_workspace", err.Error(), started)
		return "failed", err
	}

	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	// Stage 2: Detect ecosystems
	o.setStage(ctx, scanID, "detecting_ecosystems", "Detecting package ecosystems, manifests, and lockfiles")
	var ecosystems []models.EcosystemInfo
	isLicenseOnly := retryScope == "licenses_only" && parentScanID != nil && *parentScanID != ""
	if isLicenseOnly {
		ecosystems = o.loadParentEcosystems(ctx, *parentScanID)
		o.emitEvent(ctx, scanID, "detecting_ecosystems", "info", fmt.Sprintf("Reusing %d ecosystem entry(ies) from parent scan %s.", len(ecosystems), (*parentScanID)[:8]), nil)
	} else if sourceType != "sbom" {
		detected, derr := DetectEcosystems(srcDir)
		if derr != nil {
			addWarn("detecting_ecosystems", "Ecosystem detection encountered an error.")
		} else {
			ecosystems = detected
			if len(ecosystems) == 0 {
				addWarn("detecting_ecosystems", "No supported package manifests or lockfiles were detected in the repository root or subdirectories.")
			} else {
				o.emitEvent(ctx, scanID, "detecting_ecosystems", "info", fmt.Sprintf("Detected %d ecosystem entry(ies)", len(ecosystems)), map[string]any{"count": len(ecosystems)})
			}
		}
	} else {
		o.emitEvent(ctx, scanID, "detecting_ecosystems", "info", "Ecosystems will be derived directly from imported SBOM Package URLs (PURLs).", nil)
	}

	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	// Stage 3 & 4: Extracting dependencies & Generating SBOM (Syft)
	o.setStage(ctx, scanID, "generating_sbom", "Generating SBOM and component inventory using Anchore Syft")
	var components []models.Component
	var relationships []models.DependencyEdge
	var sbomRecords []models.SBOMMeta
	policy := o.loadActivePolicy(ctx)

	if isLicenseOnly {
		components, relationships, sbomRecords, scannerVersions = o.loadParentInventory(ctx, scanID, *parentScanID)
		o.emitEvent(ctx, scanID, "generating_sbom", "info", fmt.Sprintf("Reusing %d components, %d relationships, and %d SBOM artifact(s) from parent scan.", len(components), len(relationships), len(sbomRecords)), nil)
	} else if sourceType == "sbom" && sbomInputInfo != nil {
		var comps []models.Component
		var rels []models.DependencyEdge
		var spec string
		var perr error
		if sbomInputInfo.Format == "cyclonedx-json" {
			comps, rels, spec, perr = syft.ParseCycloneDX(sbomInputBytes, "imported-sbom")
		} else {
			comps, rels, spec, perr = syft.ParseSPDX(sbomInputBytes, "imported-sbom")
		}
		if perr != nil {
			addWarn("generating_sbom", "Could not fully parse imported SBOM.")
		} else {
			components = comps
			relationships = rels
			sbomRel := fmt.Sprintf("scans/%s/imported-%s", scanID, filepath.Base(sbomInputPath))
			savedRel, hash, sz, serr := o.store.SaveArtifact(sbomRel, sbomInputBytes)
			if serr == nil {
				sbomRecords = append(sbomRecords, models.SBOMMeta{
					ScanID:            scanID,
					Format:            sbomInputInfo.Format,
					SpecVersion:       spec,
					ToolName:          "imported",
					ToolVersion:       "user-supplied",
					ComponentCount:    len(comps),
					RelationshipCount: len(rels),
					ContentHash:       hash,
					SizeBytes:         sz,
					ValidationStatus:  boolStatus(sbomInputInfo.Valid),
					ValidationNotes:   sbomInputInfo.Notes,
				})
				o.insertSBOMRecord(ctx, sbomRecords[len(sbomRecords)-1], savedRel)
			}
			o.emitEvent(ctx, scanID, "generating_sbom", "info", fmt.Sprintf("Parsed %d components and %d relationships from imported SBOM", len(comps), len(rels)), nil)
		}
	} else if o.cfg.ScanMode == "lite" && (opts.SBOMGeneration || opts.DependencyGraph || opts.VulnerabilityAnalysis) {
		scannerVersions["syft"] = "unavailable (free-tier lite mode)"
		scannerVersions["supplyshield-lite"] = LiteScannerVersion
		inv, lerr := BuildLiteInventory(srcDir, opts.IncludeDevDeps)
		if lerr != nil {
			addWarn("generating_sbom", "Lite manifest parsing failed.")
		} else {
			components = inv.Components
			relationships = inv.Relationships
			for _, w := range inv.Warnings {
				addWarn("generating_sbom", w)
			}
			addWarn("generating_sbom", "Running in free-tier lite mode: pure-Go manifest parsing generated CycloneDX 1.6 SBOM. Full Anchore Syft analysis (including SPDX export) requires the full worker deployment.")
			cdxRel := fmt.Sprintf("scans/%s/sbom.cdx.json", scanID)
			if savedRel, hash, sz, werr := o.store.SaveArtifact(cdxRel, inv.CycloneDXBytes); werr == nil {
				meta := models.SBOMMeta{
					ScanID:            scanID,
					Format:            "cyclonedx-json",
					SpecVersion:       "1.6",
					ToolName:          "supplyshield-lite",
					ToolVersion:       LiteScannerVersion,
					ComponentCount:    len(inv.Components),
					RelationshipCount: len(inv.Relationships),
					ContentHash:       hash,
					SizeBytes:         sz,
					ValidationStatus:  "valid",
					ValidationNotes:   []string{"Generated via pure-Go manifest/lockfile parser in free-tier lite mode."},
				}
				o.insertSBOMRecord(ctx, meta, savedRel)
				sbomRecords = append(sbomRecords, meta)
			}
			o.emitEvent(ctx, scanID, "generating_sbom", "info", fmt.Sprintf("Lite parser discovered %d components and %d relationships from manifests/lockfiles", len(components), len(relationships)), nil)
		}
	} else if opts.SBOMGeneration || opts.DependencyGraph {
		syftCtx, syftCancel := context.WithTimeout(ctx, o.cfg.SyftTimeout)
		syftOut, serr := o.syftCli.ScanDirectory(syftCtx, srcDir, outDir)
		syftCancel()
		if serr != nil {
			scannerVersions["syft"] = "error"
			if errors.Is(serr, context.DeadlineExceeded) {
				addWarn("generating_sbom", fmt.Sprintf("Syft SBOM generation timed out after %ds.", int(o.cfg.SyftTimeout.Seconds())))
			} else {
				addWarn("generating_sbom", "Syft SBOM generation failed.")
			}
		} else {
			scannerVersions["syft"] = syftOut.ToolVersion
			components = syftOut.Components
			relationships = syftOut.Relationships
			for _, w := range syftOut.Warnings {
				addWarn("generating_sbom", w)
			}
			cdxStatus, cdxNotes := checkDocument(syftOut.CycloneDXBytes)
			if cdxStatus == "invalid" {
				addWarn("generating_sbom", "CycloneDX structural validation failed.")
			}
			// Persist CycloneDX JSON
			cdxRel := fmt.Sprintf("scans/%s/sbom.cdx.json", scanID)
			if savedRel, hash, sz, werr := o.store.SaveArtifact(cdxRel, syftOut.CycloneDXBytes); werr == nil {
				meta := models.SBOMMeta{
					ScanID:            scanID,
					Format:            "cyclonedx-json",
					SpecVersion:       syftOut.SpecCDX,
					ToolName:          "syft",
					ToolVersion:       syftOut.ToolVersion,
					ComponentCount:    len(syftOut.Components),
					RelationshipCount: len(syftOut.Relationships),
					ContentHash:       hash,
					SizeBytes:         sz,
					ValidationStatus:  cdxStatus,
					ValidationNotes:   cdxNotes,
				}
				o.insertSBOMRecord(ctx, meta, savedRel)
				sbomRecords = append(sbomRecords, meta)
			}
			// Persist SPDX JSON
			if len(syftOut.SPDXBytes) > 0 {
				spdxStatus, spdxNotes := checkDocument(syftOut.SPDXBytes)
				if spdxStatus == "invalid" {
					addWarn("generating_sbom", "SPDX structural validation failed.")
				}
				spdxComps, spdxEdges, _, _ := syft.ParseSPDX(syftOut.SPDXBytes, "syft")
				spdxRel := fmt.Sprintf("scans/%s/sbom.spdx.json", scanID)
				if savedRel, hash, sz, werr := o.store.SaveArtifact(spdxRel, syftOut.SPDXBytes); werr == nil {
					meta := models.SBOMMeta{
						ScanID:            scanID,
						Format:            "spdx-json",
						SpecVersion:       syftOut.SpecSPDX,
						ToolName:          "syft",
						ToolVersion:       syftOut.ToolVersion,
						ComponentCount:    len(spdxComps),
						RelationshipCount: len(spdxEdges),
						ContentHash:       hash,
						SizeBytes:         sz,
						ValidationStatus:  spdxStatus,
						ValidationNotes:   spdxNotes,
					}
					o.insertSBOMRecord(ctx, meta, savedRel)
					sbomRecords = append(sbomRecords, meta)
				}
			}
			o.emitEvent(ctx, scanID, "generating_sbom", "info", fmt.Sprintf("Syft %s discovered %d components and %d relationships", syftOut.ToolVersion, len(components), len(relationships)), nil)
		}
	} else {
		o.emitEvent(ctx, scanID, "generating_sbom", "info", "SBOM generation disabled by scan options.", nil)
	}

	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	// Stage 5: Analyzing vulnerabilities (OSV-Scanner + OSV.dev enrichment)
	o.setStage(ctx, scanID, "analyzing_vulnerabilities", "Running OSV-Scanner and enriching advisories via OSV.dev")
	var osvResult *osv.ScanResult
	if isLicenseOnly {
		osvResult = o.loadParentOSVResult(ctx, *parentScanID)
		o.emitEvent(ctx, scanID, "analyzing_vulnerabilities", "info", "Reusing preserved vulnerability findings from parent scan (license-only retry).", nil)
	} else if opts.VulnerabilityAnalysis {
		osvCtx, osvCancel := context.WithTimeout(ctx, o.cfg.OSVStageTimeout)
		var oerr error
		if o.cfg.ScanMode == "lite" {
			o.emitEvent(ctx, scanID, "analyzing_vulnerabilities", "info", "Querying live OSV.dev API (/v1/querybatch) in free-tier lite mode (OSV-Scanner binary not required).", nil)
			osvResult, oerr = o.osvCli.QueryBatch(osvCtx, components)
			if osvResult != nil && oerr == nil {
				osvResult.Version = "osv.dev-api (lite mode)"
				for _, c := range components {
					mp := ""
					if c.ManifestPath != nil {
						mp = *c.ManifestPath
					}
					purl := ""
					if c.PURL != nil {
						purl = *c.PURL
					}
					osvResult.Packages = append(osvResult.Packages, osv.ScanPackage{
						Name:      c.Name,
						Version:   c.Version,
						Ecosystem: c.Ecosystem,
						PURL:      purl,
						Manifest:  mp,
						IsDev:     c.IsDev,
					})
				}
			}
		} else if sourceType == "sbom" && sbomInputPath != "" {
			osvResult, oerr = o.osvCli.ScanSBOM(osvCtx, sbomInputPath, opts.IncludeDevDeps)
			if oerr != nil {
				addWarn("analyzing_vulnerabilities", "OSV-Scanner CLI SBOM scan failed; attempting direct OSV.dev querybatch lookup.")
				osvResult, oerr = o.osvCli.QueryBatch(osvCtx, components)
			}
		} else {
			osvResult, oerr = o.osvCli.ScanDirectory(osvCtx, srcDir, opts.IncludeDevDeps)
		}
		osvCancel()
		if oerr != nil {
			scannerVersions["osv-scanner"] = "error"
			if errors.Is(oerr, context.DeadlineExceeded) {
				addWarn("analyzing_vulnerabilities", fmt.Sprintf("OSV-Scanner timed out after %ds.", int(o.cfg.OSVStageTimeout.Seconds())))
			} else {
				addWarn("analyzing_vulnerabilities", "Vulnerability analysis could not complete.")
			}
		} else if osvResult != nil {
			scannerVersions["osv-scanner"] = osvResult.Version
			for _, w := range osvResult.Warnings {
				addWarn("analyzing_vulnerabilities", w)
			}
			o.emitEvent(ctx, scanID, "analyzing_vulnerabilities", "info",
				fmt.Sprintf("OSV-Scanner analyzed %d package entry(ies) and reported %d vulnerability match(es)", len(osvResult.Packages), len(osvResult.Findings)), nil)
		}
	} else {
		o.emitEvent(ctx, scanID, "analyzing_vulnerabilities", "info", "Vulnerability analysis disabled by scan options.", nil)
	}

	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	// Stage 6: Inspecting licenses (ScanCode Toolkit — filtered, cached, batched, timeout-guarded)
	o.setStage(ctx, scanID, "inspecting_licenses", "Detecting licenses and copyright notices with ScanCode Toolkit")
	var scanCodeRes *scancode.Result
	licenseStageStatus := "completed"
	if o.cfg.ScanMode == "lite" && opts.LicenseAnalysis && sourceType != "sbom" {
		licenseStageStatus = "skipped"
		scannerVersions["scancode"] = "unavailable (free-tier lite mode)"
		stageProgress["license_stage_status"] = licenseStageStatus
		addWarn("inspecting_licenses", "File-level ScanCode Toolkit detection is unavailable in free-tier lite mode. Declared manifest licenses are preserved where present; unrecognized packages are marked unknown/uninspected.")
		o.emitEvent(ctx, scanID, "inspecting_licenses", "info", "ScanCode skipped in free-tier lite mode; upgrade to the full worker deployment for file-level license & copyright scanning.", nil)
	} else if opts.LicenseAnalysis && sourceType != "sbom" {
		scCtx, scCancel := context.WithTimeout(ctx, o.cfg.ScanCodeTimeout)
		// Watch cancel_requested mid-batch so ScanCode process group terminates promptly
		cancelWatchDone := make(chan struct{})
		go func() {
			defer close(cancelWatchDone)
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-scCtx.Done():
					return
				case <-t.C:
					var cancelled bool
					if o.pool.QueryRow(ctx, `SELECT cancel_requested FROM scans WHERE id=$1`, scanID).Scan(&cancelled) == nil && cancelled {
						scCancel()
						return
					}
				}
			}
		}()

		var lastBatchLog int
		scOpts := scancode.Options{
			Processes:      o.cfg.ScanCodeProcesses,
			BatchSize:      o.cfg.ScanCodeBatchSize,
			FileTimeoutSec: o.cfg.ScanCodeFileTime,
			MaxFileBytes:   o.cfg.ScanCodeMaxBytes,
			CacheEnabled:   o.cfg.ScanCodeCache,
			Pool:           o.pool,
			ProgressHandler: func(p scancode.Progress) {
				updateStageProgress("licenses", p)
				updateStageProgress("license_stage_status", p.Status)
				// Emit informative events at key milestones without flooding scan_events
				if p.BatchesTotal > 0 && p.BatchesCompleted > lastBatchLog {
					lastBatchLog = p.BatchesCompleted
					o.emitEvent(ctx, scanID, "inspecting_licenses", "info", p.CurrentOperation, map[string]any{
						"files_discovered":  p.FilesDiscovered,
						"files_eligible":    p.FilesEligible,
						"files_processed":   p.FilesProcessed,
						"files_remaining":   p.FilesRemaining,
						"cache_hits":        p.CacheHits,
						"batches_completed": p.BatchesCompleted,
						"batches_total":     p.BatchesTotal,
					})
				}
			},
		}

		scRes, scErr := o.scanCode.ScanDirectory(scCtx, srcDir, outDir, scOpts)
		scCancel()
		<-cancelWatchDone

		if scRes != nil {
			scanCodeRes = scRes
			scannerVersions["scancode"] = scRes.Version
			stageProgress["licenses"] = scRes.Progress
			for _, w := range scRes.Warnings {
				addWarn("inspecting_licenses", w)
			}
		}
		if scErr != nil {
			if errors.Is(scErr, context.Canceled) {
				o.markCancelled(ctx, scanID, started)
				return "cancelled", ErrCancelled
			} else if errors.Is(scErr, context.DeadlineExceeded) {
				licenseStageStatus = "timed_out"
				scannerVersions["scancode"] = "timed_out"
				addWarn("inspecting_licenses", fmt.Sprintf("License inspection timed out after %ds; valid SBOM and vulnerability results were preserved. Use 'Retry License Stage' to resume with cached results.", int(o.cfg.ScanCodeTimeout.Seconds())))
			} else {
				licenseStageStatus = "failed"
				scannerVersions["scancode"] = "error"
				addWarn("inspecting_licenses", "ScanCode Toolkit license inspection failed; license coverage is incomplete. Valid SBOM and vulnerability results were preserved.")
			}
		} else if scRes != nil {
			licenseStageStatus = scRes.Progress.Status
			if licenseStageStatus == "" {
				licenseStageStatus = "completed"
			}
			o.emitEvent(ctx, scanID, "inspecting_licenses", "info",
				fmt.Sprintf("ScanCode inspected %d/%d eligible files (%d discovered, %d skipped, %d cache hits, %d dedup hits) and found license/copyright evidence in %d file(s)",
					scRes.Progress.FilesProcessed, scRes.Progress.FilesEligible, scRes.Progress.FilesDiscovered,
					scRes.Progress.FilesSkipped, scRes.Progress.CacheHits, scRes.Progress.DedupHits, len(scRes.Detections)),
				map[string]any{
					"files_discovered": scRes.Progress.FilesDiscovered,
					"files_eligible":   scRes.Progress.FilesEligible,
					"files_processed":  scRes.Progress.FilesProcessed,
					"files_skipped":    scRes.Progress.FilesSkipped,
					"cache_hits":       scRes.Progress.CacheHits,
					"dedup_hits":       scRes.Progress.DedupHits,
					"elapsed_ms":       scRes.Progress.ElapsedMS,
				})
		}
		stageProgress["license_stage_status"] = licenseStageStatus
	} else if sourceType == "sbom" {
		licenseStageStatus = "skipped"
		stageProgress["license_stage_status"] = licenseStageStatus
		o.emitEvent(ctx, scanID, "inspecting_licenses", "info", "ScanCode filesystem detection skipped for SBOM-only import; using declared SBOM licenses.", nil)
	} else {
		licenseStageStatus = "disabled"
		stageProgress["license_stage_status"] = licenseStageStatus
		o.emitEvent(ctx, scanID, "inspecting_licenses", "info", "License analysis disabled by scan options.", nil)
	}

	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}

	// Stage 7: Normalizing results & evaluating policies
	o.setStage(ctx, scanID, "normalizing_results", "Normalizing findings, correlating dependency paths, and evaluating policies")

	// Merge any OSV packages missing from Syft inventory (so we never drop discovered dependencies)
	compByKey := make(map[string]int, len(components))
	for i, c := range components {
		compByKey[pkgKey(c.Ecosystem, c.Name, c.Version)] = i
	}
	if osvResult != nil {
		for _, p := range osvResult.Packages {
			k := pkgKey(p.Ecosystem, p.Name, p.Version)
			if _, exists := compByKey[k]; !exists {
				ref := p.PURL
				if ref == "" {
					ref = fmt.Sprintf("osv:%s:%s@%s", p.Ecosystem, p.Name, p.Version)
				}
				var purlPtr, manifestPtr *string
				if p.PURL != "" {
					pp := p.PURL
					purlPtr = &pp
				}
				if p.Manifest != "" {
					mp := p.Manifest
					manifestPtr = &mp
				}
				compByKey[k] = len(components)
				components = append(components, models.Component{
					BOMRef:        ref,
					Name:          p.Name,
					Version:       p.Version,
					Ecosystem:     p.Ecosystem,
					PURL:          purlPtr,
					ComponentType: "library",
					Hashes:        map[string]string{},
					Licenses:      []string{},
					IsDev:         p.IsDev,
					ManifestPath:  manifestPtr,
					SourceScanner: "osv-scanner",
					Metadata:      map[string]any{},
				})
			}
		}
	}

	// Build parent lookup map for real dependency path reconstruction (only from actual edges!)
	parentMap := classify(srcDir, components, relationships)
	compByRef := make(map[string]models.Component, len(components))
	for _, c := range components {
		compByRef[c.BOMRef] = c
	}
	if sourceType == "sbom" || opts.SBOMGeneration || opts.DependencyGraph {
		var stored int
		if err := o.pool.QueryRow(ctx, `SELECT COUNT(*) FROM sboms WHERE scan_id=$1`, scanID).Scan(&stored); err != nil || stored == 0 || stored != len(sbomRecords) {
			addWarn("generating_sbom", "SBOM storage incomplete. Check available artifacts.")
		}
	}
	if len(components) == 0 {
		addWarn("normalizing_results", "No package inventory recovered. Coverage is unavailable.")
	}
	if !opts.VulnerabilityAnalysis || osvResult == nil || len(osvResult.Packages) == 0 {
		addWarn("normalizing_results", "Vulnerability coverage unavailable.")
	}
	if !opts.LicenseAnalysis {
		addWarn("normalizing_results", "License inspection disabled.")
	}
	if osvResult != nil {
		raw, e := json.Marshal(osvResult)
		if e == nil {
			_, _, _, e = o.store.SaveArtifact(fmt.Sprintf("scans/%s/osv-matches.json", scanID), raw)
		}
		if e != nil {
			addWarn("normalizing_results", "Could not retain pre-deduplication evidence.")
		}
	}
	// Persist ecosystems
	ecoCounts := make(map[string]int)
	for _, c := range components {
		ecoCounts[c.Ecosystem]++
	}
	if sourceType == "sbom" {
		for ecoName, cnt := range ecoCounts {
			ecosystems = append(ecosystems, models.EcosystemInfo{
				Name:           ecoName,
				PackageManager: "sbom",
				SupportLevel:   "supported",
				ManifestPaths:  []string{},
				LockfilePaths:  []string{},
				Notes:          "Derived from imported SBOM component PURLs.",
				ComponentCount: cnt,
			})
		}
	} else {
		for i := range ecosystems {
			for ecoName, cnt := range ecoCounts {
				if strings.EqualFold(ecoName, ecosystems[i].Name) ||
					(ecosystems[i].Name == "javascript" && ecoName == "npm") ||
					(ecosystems[i].Name == "python" && ecoName == "PyPI") ||
					(ecosystems[i].Name == "java" && ecoName == "Maven") ||
					(ecosystems[i].Name == "rust" && ecoName == "crates.io") {
					ecosystems[i].ComponentCount = cnt
				}
			}
		}
	}

	// Persist components, relationships, vulnerabilities, licenses in DB
	compIDByRef := make(map[string]string, len(components))
	compIDByKey := make(map[string]string, len(components))
	var directCount, transitiveCount, missingMeta int

	tx, err := o.pool.Begin(ctx)
	if err != nil {
		o.failScan(ctx, scanID, "normalizing_results", "Database transaction error", started)
		return "failed", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, eco := range ecosystems {
		mJSON, _ := json.Marshal(eco.ManifestPaths)
		lJSON, _ := json.Marshal(eco.LockfilePaths)
		_, _ = tx.Exec(ctx, `
			INSERT INTO ecosystems (scan_id, name, package_manager, support_level, manifest_paths, lockfile_paths, notes, component_count)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8)
			ON CONFLICT (scan_id, name, package_manager) DO UPDATE SET
				component_count = EXCLUDED.component_count,
				manifest_paths = EXCLUDED.manifest_paths,
				lockfile_paths = EXCLUDED.lockfile_paths
		`, scanID, eco.Name, eco.PackageManager, eco.SupportLevel, string(mJSON), string(lJSON), eco.Notes, eco.ComponentCount)
	}

	for _, c := range components {
		id := uuid.New().String()
		if c.IsDirect {
			directCount++
		} else if c.Depth != nil && *c.Depth > 1 {
			transitiveCount++
		}
		if len(c.Licenses) == 0 || c.PURL == nil || *c.PURL == "" || c.Version == "" {
			missingMeta++
		}
		hJSON, _ := json.Marshal(c.Hashes)
		lJSON, _ := json.Marshal(c.Licenses)
		mJSON, _ := json.Marshal(c.Metadata)
		_, err := tx.Exec(ctx, `
			INSERT INTO components (
				id, scan_id, bom_ref, name, version, ecosystem, purl, component_type, supplier,
				hashes, licenses, is_direct, depth, is_dev, manifest_path, source_scanner, metadata
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12,$13,$14,$15,$16,$17::jsonb)
			ON CONFLICT (scan_id, bom_ref) DO NOTHING
		`, id, scanID, c.BOMRef, c.Name, c.Version, c.Ecosystem, c.PURL, c.ComponentType, c.Supplier,
			string(hJSON), string(lJSON), c.IsDirect, c.Depth, c.IsDev, c.ManifestPath, c.SourceScanner, string(mJSON))
		if err != nil {
			o.failScan(ctx, scanID, "normalizing_results", "Failed saving components.", started)
			return "failed", err
		}
		compIDByRef[c.BOMRef] = id
		compIDByKey[pkgKey(c.Ecosystem, c.Name, c.Version)] = id
	}

	for _, rel := range relationships {
		_, _ = tx.Exec(ctx, `
			INSERT INTO dependency_relationships (scan_id, parent_bom_ref, child_bom_ref, relationship_type, source_scanner)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (scan_id, parent_bom_ref, child_bom_ref, relationship_type) DO NOTHING
		`, scanID, rel.ParentBOMRef, rel.ChildBOMRef, rel.RelationshipType, rel.SourceScanner)
	}

	// Persist vulnerabilities & occurrences (preserving existing project triage decisions by fingerprint!)
	priorTriage := make(map[string]struct{ Status, Reason string })
	tRows, _ := tx.Query(ctx, `SELECT fingerprint, status, reason FROM triage_decisions WHERE project_id = $1 ORDER BY updated_at`, projectID)
	if tRows != nil {
		for tRows.Next() {
			var fp, st, rs string
			if tRows.Scan(&fp, &st, &rs) == nil {
				priorTriage[fp] = struct{ Status, Reason string }{st, rs}
			}
		}
		tRows.Close()
	}

	var riskInputs []risk.FindingInput
	summary := models.ScanSummary{
		TotalComponents:    len(components),
		DirectComponents:   directCount,
		TransitiveCount:    transitiveCount,
		EcosystemCount:     len(ecosystems),
		MissingMetadata:    missingMeta,
		RelationshipCount:  len(relationships),
		EcosystemBreakdown: ecoCounts,
	}

	seenFP := make(map[string]bool)
	if osvResult != nil {
		for _, f := range osvResult.Findings {
			fp := findingFingerprint(f.PrimaryID, f.Ecosystem, f.PackageName, f.InstalledVersion)
			if seenFP[fp] {
				continue
			}
			seenFP[fp] = true

			aliasesJSON, _ := json.Marshal(nonNilSlice(f.Aliases))
			refsJSON, _ := json.Marshal(nonNilSlice(f.References))
			var vulnUUID string
			err := tx.QueryRow(ctx, `
				INSERT INTO vulnerabilities (
					primary_id, aliases, title, description, severity, cvss_score, cvss_vector, cvss_source,
					published_at, modified_at, references_json, source_name
				) VALUES ($1,$2::jsonb,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'OSV')
				ON CONFLICT (primary_id) DO UPDATE SET
					title = EXCLUDED.title,
					description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE vulnerabilities.description END,
					severity = CASE WHEN EXCLUDED.severity <> 'UNKNOWN' THEN EXCLUDED.severity ELSE vulnerabilities.severity END,
					cvss_score = COALESCE(EXCLUDED.cvss_score, vulnerabilities.cvss_score),
					cvss_vector = COALESCE(EXCLUDED.cvss_vector, vulnerabilities.cvss_vector),
					references_json = CASE WHEN jsonb_array_length(EXCLUDED.references_json) > 0 THEN EXCLUDED.references_json ELSE vulnerabilities.references_json END,
					updated_at = NOW()
				RETURNING id
			`, f.PrimaryID, string(aliasesJSON), f.Title, f.Description, f.Severity, f.CVSSScore, f.CVSSVector, f.CVSSSource,
				f.PublishedAt, f.ModifiedAt, string(refsJSON)).Scan(&vulnUUID)
			if err != nil {
				continue
			}

			var compID *string
			isDirect := false
			depPath := []string{}
			k := pkgKey(f.Ecosystem, f.PackageName, f.InstalledVersion)
			if cid, ok := compIDByKey[k]; ok {
				cCopy := cid
				compID = &cCopy
				if idx, ok2 := compByKey[k]; ok2 {
					isDirect = components[idx].IsDirect
					if components[idx].Depth != nil {
						depPath = buildDepPath(components[idx].BOMRef, parentMap, compByRef)
					}
				}
			}
			pathJSON, _ := json.Marshal(depPath)

			evidence := map[string]any{
				"source":        "osv-scanner",
				"manifest_path": f.ManifestPath,
				"purl":          f.PURL,
				"is_dev":        f.IsDev,
				"max_severity":  f.MaxSeverityHint,
			}
			evJSON, _ := json.Marshal(evidence)

			remediation := buildRemediation(f.Ecosystem, f.PackageName, f.InstalledVersion, f.FixedVersion, f.FixAvailable, f.ManifestPath)
			remJSON, _ := json.Marshal(remediation)

			occID := uuid.New().String()
			_, err = tx.Exec(ctx, `
				INSERT INTO vulnerability_occurrences (
					id, scan_id, project_id, vulnerability_id, component_id, package_name, installed_version,
					ecosystem, purl, manifest_path, is_direct, dependency_path, affected_range, fixed_version,
					fix_available, severity, cvss_score, scanner_name, scanner_version, evidence, remediation, fingerprint
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16,$17,$18,$19,$20::jsonb,$21::jsonb,$22)
				ON CONFLICT (scan_id, fingerprint) DO NOTHING
			`, occID, scanID, projectID, vulnUUID, compID, f.PackageName, f.InstalledVersion,
				f.Ecosystem, nullableStr(f.PURL), nullableStr(f.ManifestPath), isDirect, string(pathJSON),
				nullableStr(f.AffectedRange), nullableStr(f.FixedVersion), f.FixAvailable, f.Severity, f.CVSSScore,
				"osv-scanner", nullableStr(osvResult.Version), string(evJSON), string(remJSON), fp)
			if err != nil {
				continue
			}

			triageStatus := "open"
			if prev, ok := priorTriage[fp]; ok && prev.Status != "resolved" {
				triageStatus = prev.Status
				_, _ = tx.Exec(ctx, `
					INSERT INTO triage_decisions (occurrence_id, project_id, fingerprint, status, reason, updated_by)
					VALUES ($1,$2,$3,$4,$5,'carried-forward')
					ON CONFLICT (occurrence_id) DO NOTHING
				`, occID, projectID, fp, prev.Status, prev.Reason)
			}

			summary.TotalVulns++
			switch f.Severity {
			case "CRITICAL":
				summary.CriticalVulns++
			case "HIGH":
				summary.HighVulns++
			case "MEDIUM":
				summary.MediumVulns++
			case "LOW":
				summary.LowVulns++
			default:
				summary.UnknownVulns++
			}
			if f.FixAvailable {
				summary.FixableVulns++
			}

			riskInputs = append(riskInputs, risk.FindingInput{
				Severity:     f.Severity,
				IsDirect:     isDirect,
				FixAvailable: f.FixAvailable,
				TriageStatus: triageStatus,
			})
		}
	}

	// Persist license findings from both Syft/SBOM component metadata AND ScanCode file evidence
	var licCounts risk.LicenseCounts
	seenLic := make(map[string]bool)
	recordLicense := func(compID *string, pkgName, pkgVer, eco, expr, src string, conf *float64, evPath, evExcerpt string, holders []string) {
		eval := policies.ClassifyLicense(expr, policy)
		key := fmt.Sprintf("%s|%s|%s|%s|%s|%s", eco, pkgName, pkgVer, expr, src, derefStr(compID))
		if seenLic[key] {
			return
		}
		seenLic[key] = true

		_, _ = tx.Exec(ctx, `
			INSERT INTO licenses (spdx_id, name, category)
			VALUES ($1, $2, $3)
			ON CONFLICT (spdx_id) DO NOTHING
		`, eval.SPDXID, eval.SPDXID, eval.Category)

		hJSON, _ := json.Marshal(nonNilSlice(holders))
		_, _ = tx.Exec(ctx, `
			INSERT INTO license_occurrences (
				scan_id, component_id, package_name, package_version, ecosystem, spdx_id, license_expression,
				detection_source, confidence, evidence_path, evidence_excerpt, copyright_holders,
				policy_status, conflict_reason, suggested_action
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15)
		`, scanID, compID, pkgName, pkgVer, eco, eval.SPDXID, nonEmpty(expr, "UNKNOWN"),
			src, conf, nullableStr(evPath), nullableStr(evExcerpt), string(hJSON),
			eval.PolicyStatus, nullableStr(eval.ConflictReason), nullableStr(eval.SuggestedAction))

		summary.LicenseFindings++
		switch eval.PolicyStatus {
		case "allowed":
			summary.LicenseAllowed++
		case "review_required":
			summary.LicenseReview++
			licCounts.Review++
		case "restricted":
			summary.LicenseRestricted++
			licCounts.Restricted++
		case "denied":
			summary.LicenseDenied++
			licCounts.Denied++
		default:
			if src == "not-inspected" {
				summary.NotInspected++
				return
			}
			summary.LicenseUnknown++
			licCounts.Unknown++
		}
	}

	// From component metadata
	for _, c := range components {
		var cidPtr *string
		if cid, ok := compIDByRef[c.BOMRef]; ok {
			cc := cid
			cidPtr = &cc
		}
		if !opts.LicenseAnalysis || (len(c.Licenses) == 0 && c.SourceScanner == "osv-scanner") {
			recordLicense(cidPtr, c.Name, c.Version, c.Ecosystem, "UNKNOWN", "not-inspected", nil, derefStr(c.ManifestPath), "", nil)
		} else if len(c.Licenses) == 0 {
			recordLicense(cidPtr, c.Name, c.Version, c.Ecosystem, "UNKNOWN", c.SourceScanner+"-metadata", nil, derefStr(c.ManifestPath), "", nil)
		} else {
			source := c.SourceScanner + "-metadata"
			if path, ok := c.Metadata["license_source"].(string); ok {
				source = "lockfile metadata"
				c.ManifestPath = &path
			}
			for _, lic := range c.Licenses {
				recordLicense(cidPtr, c.Name, c.Version, c.Ecosystem, lic, source, nil, derefStr(c.ManifestPath), "", nil)
			}
		}
	}

	// From ScanCode Toolkit detections
	if scanCodeRes != nil {
		for _, d := range scanCodeRes.Detections {
			expr := d.SPDXExpression
			if expr == "" {
				expr = d.LicenseKey
			}
			conf := d.Confidence
			recordLicense(nil, d.FilePath, "", "source-file", expr, "scancode-toolkit", &conf, d.FilePath, d.EvidenceExcerpt, d.CopyrightHolders)
		}
	}

	if summary.NotInspected > 0 && opts.LicenseAnalysis {
		addWarn("normalizing_results", fmt.Sprintf("%d components lack inspectable license metadata.", summary.NotInspected))
	}
	// Calculate transparent explainable risk score
	riskResult := risk.Calculate(risk.Inputs{
		Findings:         riskInputs,
		LicenseSummary:   licCounts,
		MissingMetadata:  missingMeta,
		TotalComponents:  len(components),
		PartialCoverage:  len(warnings) > 0,
		CoverageNotes:    warnings,
		EnrichmentSource: "OSV-Scanner + OSV.dev + Syft + ScanCode",
	}, policy.RiskWeights, policy.Version)

	riskResult.Breakdown["policy"] = policy
	riskResult.Breakdown["license_stage_status"] = licenseStageStatus
	riskResult.Breakdown["unclassified_components"] = len(components) - directCount - transitiveCount
	if osvResult != nil {
		riskResult.Breakdown["package_entries"] = len(osvResult.Packages)
		riskResult.Breakdown["raw_matches"] = len(osvResult.Findings)
	}
	if err := checkCancel(); err != nil {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", err
	}
	if err := tx.Commit(ctx); err != nil {
		o.failScan(ctx, scanID, "normalizing_results", "Failed committing scan results.", started)
		return "failed", err
	}

	// Stage 8: Finalizing report
	o.setStage(ctx, scanID, "finalizing_report", "Generating downloadable JSON, CSV, and HTML security reports")
	finalStatus := "completed"
	if len(warnings) > 0 {
		finalStatus = "completed_with_warnings"
	}
	completed := time.Now().UTC()
	durationMS := completed.Sub(started).Milliseconds()

	var score, grade any = riskResult.Score, riskResult.Grade
	if osvResult == nil || len(osvResult.Packages) == 0 || len(components) == 0 {
		score = nil
		grade = nil
		riskResult.Breakdown["unrated"] = true
	}
	sumJSON, _ := json.Marshal(summary)
	verJSON, _ := json.Marshal(scannerVersions)
	warnJSON, _ := json.Marshal(nonNilSlice(warnings))
	rbJSON, _ := json.Marshal(riskResult.Breakdown)
	spJSON, _ := json.Marshal(stageProgress)

	tag, err := o.pool.Exec(ctx, `
		UPDATE scans SET
			status = $1,
			scanner_versions = $2::jsonb,
			summary = $3::jsonb,
			risk_score = $4,
			risk_grade = $5,
			risk_breakdown = $6::jsonb,
			policy_version = $7,
			warnings = $8::jsonb,
			stage_progress = $9::jsonb,
			last_heartbeat_at = NOW(),
			completed_at = $10,
			duration_ms = $11,
			updated_at = NOW()
		WHERE id = $12 AND NOT cancel_requested
	`, finalStatus, string(verJSON), string(sumJSON), score, grade, string(rbJSON),
		policy.Version, string(warnJSON), string(spJSON), completed, durationMS, scanID)
	if err != nil {
		return "failed", err
	}

	if tag.RowsAffected() != 1 {
		o.markCancelled(ctx, scanID, started)
		return "cancelled", ErrCancelled
	}
	// Generate reports from persisted data
	o.generateReports(ctx, scanID, projectID, components, ecosystems, sbomRecords)
	var reportsSaved int
	if err := o.pool.QueryRow(ctx, `SELECT COUNT(*) FROM reports WHERE scan_id=$1`, scanID).Scan(&reportsSaved); err != nil || reportsSaved != 3 {
		o.emitEvent(ctx, scanID, "finalizing_report", "error", "One or more report artifacts could not be saved.", nil)
	}

	o.emitEvent(ctx, scanID, finalStatus, "info",
		fmt.Sprintf("Scan finished (%s) in %dms — %d components, %d vulnerabilities, risk score %v (%v)",
			finalStatus, durationMS, summary.TotalComponents, summary.TotalVulns, score, grade), nil)

	return finalStatus, nil
}

func (o *Orchestrator) generateReports(ctx context.Context, scanID, projectID string, components []models.Component, ecosystems []models.EcosystemInfo, sboms []models.SBOMMeta) {
	var proj models.Project
	_ = o.pool.QueryRow(ctx, `SELECT id, name, description, source_type, repository_url, default_branch, created_at, updated_at FROM projects WHERE id = $1`, projectID).
		Scan(&proj.ID, &proj.Name, &proj.Description, &proj.SourceType, &proj.RepositoryURL, &proj.DefaultBranch, &proj.CreatedAt, &proj.UpdatedAt)

	var sc models.Scan
	var optsRaw, verRaw, sumRaw, rbRaw, warnRaw []byte
	_ = o.pool.QueryRow(ctx, `
		SELECT id, project_id, status, source_type, source_ref, commit_sha, options, scanner_versions,
		       summary, risk_score, risk_grade, risk_breakdown, policy_version, warnings, started_at, completed_at, duration_ms, created_at, updated_at
		FROM scans WHERE id = $1
	`, scanID).Scan(&sc.ID, &sc.ProjectID, &sc.Status, &sc.SourceType, &sc.SourceRef, &sc.CommitSHA,
		&optsRaw, &verRaw, &sumRaw, &sc.RiskScore, &sc.RiskGrade, &rbRaw, &sc.PolicyVersion, &warnRaw,
		&sc.StartedAt, &sc.CompletedAt, &sc.DurationMS, &sc.CreatedAt, &sc.UpdatedAt)
	_ = json.Unmarshal(optsRaw, &sc.Options)
	_ = json.Unmarshal(verRaw, &sc.ScannerVersions)
	_ = json.Unmarshal(sumRaw, &sc.Summary)
	_ = json.Unmarshal(rbRaw, &sc.RiskBreakdown)
	_ = json.Unmarshal(warnRaw, &sc.Warnings)

	var vulns []models.VulnerabilityFinding
	vRows, err := o.pool.Query(ctx, `
		SELECT vo.id, vo.scan_id, vo.project_id, v.primary_id, v.title, v.description, vo.severity, vo.cvss_score,
		       vo.package_name, vo.installed_version, vo.ecosystem, vo.manifest_path, vo.is_direct, vo.dependency_path, vo.affected_range,
		       vo.fixed_version, vo.fix_available, vo.scanner_name, COALESCE(td.status, 'open')
		FROM vulnerability_occurrences vo
		CROSS JOIN LATERAL jsonb_populate_record(NULL::vulnerabilities,vo.advisory) v
		LEFT JOIN triage_decisions td ON td.occurrence_id = vo.id
		WHERE vo.scan_id = $1
		ORDER BY CASE vo.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, vo.package_name
	`, scanID)
	if err == nil {
		for vRows.Next() {
			var vf models.VulnerabilityFinding
			if vRows.Scan(&vf.ID, &vf.ScanID, &vf.ProjectID, &vf.PrimaryID, &vf.Title, &vf.Description, &vf.Severity, &vf.CVSSScore,
				&vf.PackageName, &vf.InstalledVersion, &vf.Ecosystem, &vf.ManifestPath, &vf.IsDirect, &vf.DependencyPath, &vf.AffectedRange,
				&vf.FixedVersion, &vf.FixAvailable, &vf.ScannerName, &vf.TriageStatus) == nil {
				vulns = append(vulns, vf)
			}
		}
		vRows.Close()
	}

	var lics []models.LicenseFinding
	lRows, err := o.pool.Query(ctx, `
		SELECT id, scan_id, package_name, package_version, ecosystem, spdx_id, license_expression,
		       detection_source, evidence_path, policy_status, conflict_reason, suggested_action
		FROM license_occurrences WHERE scan_id = $1 ORDER BY policy_status DESC, package_name
	`, scanID)
	if err == nil {
		for lRows.Next() {
			var lf models.LicenseFinding
			if lRows.Scan(&lf.ID, &lf.ScanID, &lf.PackageName, &lf.PackageVersion, &lf.Ecosystem, &lf.SPDXID,
				&lf.LicenseExpression, &lf.DetectionSource, &lf.EvidencePath, &lf.PolicyStatus, &lf.ConflictReason, &lf.SuggestedAction) == nil {
				lics = append(lics, lf)
			}
		}
		lRows.Close()
	}

	bundle := reports.Bundle{Components: components, Ecosystems: ecosystems, SBOMs: sboms,
		Project:         proj,
		Scan:            sc,
		Vulnerabilities: vulns,
		Licenses:        lics,
	}

	if data, err := reports.BuildJSON(bundle); err == nil {
		o.saveReport(ctx, scanID, "json", data)
	}
	if data, err := reports.BuildCSV(bundle); err == nil {
		o.saveReport(ctx, scanID, "csv", data)
	}
	if data, err := reports.BuildHTML(bundle); err == nil {
		o.saveReport(ctx, scanID, "html", data)
	}
}

func (o *Orchestrator) saveReport(ctx context.Context, scanID, format string, data []byte) {
	rel := fmt.Sprintf("scans/%s/report.%s", scanID, format)
	savedRel, hash, sz, err := o.store.SaveArtifact(rel, data)
	if err != nil {
		return
	}
	_, _ = o.pool.Exec(ctx, `
		INSERT INTO reports (scan_id, format, artifact_path, size_bytes, content_hash)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (scan_id, format) DO UPDATE SET
			artifact_path = EXCLUDED.artifact_path,
			size_bytes = EXCLUDED.size_bytes,
			content_hash = EXCLUDED.content_hash,
			created_at = NOW()
	`, scanID, format, savedRel, sz, hash)
}

func (o *Orchestrator) insertSBOMRecord(ctx context.Context, m models.SBOMMeta, relPath string) {
	notesJSON, _ := json.Marshal(nonNilSlice(m.ValidationNotes))
	_, _ = o.pool.Exec(ctx, `
		INSERT INTO sboms (
			scan_id, format, spec_version, tool_name, tool_version, component_count, relationship_count,
			content_hash, size_bytes, artifact_path, validation_status, validation_notes
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
		ON CONFLICT (scan_id, format) DO UPDATE SET
			artifact_path = EXCLUDED.artifact_path,
			content_hash = EXCLUDED.content_hash,
			size_bytes = EXCLUDED.size_bytes,
			component_count = EXCLUDED.component_count,
			relationship_count = EXCLUDED.relationship_count,
			created_at = NOW()
	`, m.ScanID, m.Format, m.SpecVersion, m.ToolName, m.ToolVersion, m.ComponentCount, m.RelationshipCount,
		m.ContentHash, m.SizeBytes, relPath, m.ValidationStatus, string(notesJSON))
}

func (o *Orchestrator) clearPriorResults(ctx context.Context, scanID string) {
	_, _ = o.pool.Exec(ctx, `DELETE FROM ecosystems WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM dependency_relationships WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM license_occurrences WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM vulnerability_occurrences WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM components WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM sboms WHERE scan_id = $1`, scanID)
	_, _ = o.pool.Exec(ctx, `DELETE FROM reports WHERE scan_id = $1`, scanID)
}

func (o *Orchestrator) loadActivePolicy(ctx context.Context) models.SecurityPolicy {
	var p models.SecurityPolicy
	var allowed, review, restricted, denied, weights []byte
	err := o.pool.QueryRow(ctx, `
		SELECT id, name, version, allowed_licenses, review_licenses, restricted_licenses, denied_licenses, risk_weights, notes, updated_at
		FROM security_policies WHERE name = 'default' LIMIT 1
	`).Scan(&p.ID, &p.Name, &p.Version, &allowed, &review, &restricted, &denied, &weights, &p.Notes, &p.UpdatedAt)
	if err != nil {
		return models.SecurityPolicy{
			Version:            "1.0.0",
			AllowedLicenses:    []string{"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"},
			ReviewLicenses:     []string{"MPL-2.0", "LGPL-3.0-only"},
			RestrictedLicenses: []string{"GPL-3.0-only", "GPL-2.0-only"},
			DeniedLicenses:     []string{"AGPL-3.0-only"},
			RiskWeights: models.RiskWeights{
				CriticalVulnWeight: 20, HighVulnWeight: 10, MediumVulnWeight: 4, LowVulnWeight: 1,
				DirectVulnMultiplier: 1.25, UnfixedVulnMultiplier: 1.15,
				DeniedLicenseWeight: 12, RestrictedLicenseWeight: 6, UnknownLicenseWeight: 1,
				MissingMetadataWeight: 0.5, MaxScore: 100,
			},
		}
	}
	_ = json.Unmarshal(allowed, &p.AllowedLicenses)
	_ = json.Unmarshal(review, &p.ReviewLicenses)
	_ = json.Unmarshal(restricted, &p.RestrictedLicenses)
	_ = json.Unmarshal(denied, &p.DeniedLicenses)
	_ = json.Unmarshal(weights, &p.RiskWeights)
	return p
}

func (o *Orchestrator) setStage(ctx context.Context, scanID, stage, msg string) {
	_, _ = o.pool.Exec(ctx, `UPDATE scans SET status = $1, last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $2`, stage, scanID)
	o.emitEvent(ctx, scanID, stage, "info", msg, nil)
}

func (o *Orchestrator) emitEvent(ctx context.Context, scanID, stage, level, msg string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	dJSON, _ := json.Marshal(details)
	_, _ = o.pool.Exec(ctx, `
		INSERT INTO scan_events (scan_id, stage, level, message, details)
		VALUES ($1, $2, $3, $4, $5::jsonb)
	`, scanID, stage, level, msg, string(dJSON))
}

func (o *Orchestrator) failScan(ctx context.Context, scanID, stage, msg string, started time.Time) {
	dur := time.Since(started).Milliseconds()
	_, _ = o.pool.Exec(ctx, `
		UPDATE scans SET status = 'failed', error_message = $1, completed_at = NOW(), duration_ms = $2, updated_at = NOW()
		WHERE id = $3
	`, msg, dur, scanID)
	o.emitEvent(ctx, scanID, stage, "error", msg, nil)
}

func (o *Orchestrator) markCancelled(ctx context.Context, scanID string, started time.Time) {
	dur := time.Since(started).Milliseconds()
	_, _ = o.pool.Exec(ctx, `
		UPDATE scans SET status = 'cancelled', completed_at = NOW(), duration_ms = $1, updated_at = NOW()
		WHERE id = $2
	`, dur, scanID)
	o.emitEvent(ctx, scanID, "cancelled", "warn", "Scan was cancelled before completion.", nil)
}

func findingFingerprint(vulnID, eco, pkg, ver string) string {
	raw := strings.ToLower(vulnID + "|" + eco + "|" + pkg + "|" + ver)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func pkgKey(eco, name, ver string) string {
	return strings.ToLower(eco + "|" + name + "|" + ver)
}

func buildDepPath(targetRef string, parentMap map[string]string, compByRef map[string]models.Component) []string {
	var rev []string
	visited := map[string]bool{}
	curr := targetRef
	for curr != "" && !visited[curr] && len(rev) < 10 {
		visited[curr] = true
		if c, ok := compByRef[curr]; ok {
			label := c.Name
			if c.Version != "" {
				label += "@" + c.Version
			}
			rev = append(rev, label)
		} else {
			rev = append(rev, curr)
		}
		curr = parentMap[curr]
	}
	// Reverse to root -> leaf order
	out := make([]string, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

func buildRemediation(eco, pkg, installed, fixed string, fixAvailable bool, manifest string) map[string]any {
	rem := map[string]any{
		"verified_fix":   fixAvailable,
		"installed":      installed,
		"fixed_version":  fixed,
		"manifest_path":  manifest,
		"recommendation": "",
		"command":        "",
	}
	if !fixAvailable || fixed == "" {
		rem["recommendation"] = "Suggested investigation: no verified fixed version was published in the advisory data. Check upstream issues, consider mitigating controls, or evaluate alternative packages."
		return rem
	}
	rem["recommendation"] = fmt.Sprintf("Upgrade %s from %s to %s (or newer patched release). Review changelog for breaking changes and run your test suite after updating.", pkg, installed, fixed)
	switch strings.ToLower(eco) {
	case "npm", "javascript":
		rem["command"] = fmt.Sprintf("npm install %s@%s", pkg, fixed)
	case "pypi", "python":
		rem["command"] = fmt.Sprintf("pip install \"%s>=%s\"", pkg, fixed)
	case "go", "golang":
		rem["command"] = fmt.Sprintf("go get %s@v%s && go mod tidy", pkg, strings.TrimPrefix(fixed, "v"))
	case "crates.io", "cargo", "rust":
		rem["command"] = fmt.Sprintf("cargo update -p %s --precise %s", pkg, fixed)
	}
	return rem
}

func nullableStr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := s
	return &v
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	if sha == "" {
		return "unknown"
	}
	return sha
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func boolStatus(valid bool) string {
	if valid {
		return "valid"
	}
	return "invalid"
}

func checkDocument(data []byte) (string, []string) {
	if _, err := DetectAndValidateSBOM(data); err != nil {
		return "invalid", []string{"Inventory structure could not be verified."}
	}
	return "valid", []string{"Basic structure checked. Full schema conformance not verified."}
}
