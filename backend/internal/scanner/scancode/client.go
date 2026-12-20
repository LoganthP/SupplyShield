package scancode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Options struct {
	Processes       int
	BatchSize       int
	FileTimeoutSec  int
	MaxFileBytes    int64
	CacheEnabled    bool
	Pool            *pgxpool.Pool
	ProgressHandler func(Progress)
}

type Progress struct {
	Status           string         `json:"status"` // running | completed | incomplete | timed_out | failed | cancelled
	FilesDiscovered  int            `json:"files_discovered"`
	FilesEligible    int            `json:"files_eligible"`
	FilesProcessed   int            `json:"files_processed"`
	FilesRemaining   int            `json:"files_remaining"`
	FilesSkipped     int            `json:"files_skipped"`
	SkippedByReason  map[string]int `json:"skipped_by_reason"`
	CacheHits        int            `json:"cache_hits"`
	DedupHits        int            `json:"dedup_hits"`
	BatchesCompleted int            `json:"batches_completed"`
	BatchesTotal     int            `json:"batches_total"`
	CurrentOperation string         `json:"current_operation"`
	StartedAt        string         `json:"started_at"`
	LastActivityAt   string         `json:"last_activity_at"`
	ElapsedMS        int64          `json:"elapsed_ms"`
	DetectionsFound  int            `json:"detections_found"`
	ErrorFiles       int            `json:"error_files"`
	ConfigHash       string         `json:"config_hash"`
	ScannerVersion   string         `json:"scanner_version"`
	CacheEnabled     bool           `json:"cache_enabled"`
}

type Client struct {
	BinPath string
}

func NewClient(binPath string) *Client {
	return &Client{BinPath: binPath}
}

func (c *Client) Version(ctx context.Context) string {
	vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, c.BinPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "unavailable"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(line), "scancode version") {
			return strings.TrimSpace(line)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return "unknown"
}

type Detection struct {
	FilePath         string
	SPDXExpression   string
	LicenseKey       string
	Confidence       float64
	EvidenceExcerpt  string
	CopyrightHolders []string
	FromCache        bool
}

type Result struct {
	Detections []Detection
	Warnings   []string
	Version    string
	Progress   Progress
	TimedOut   bool
}

func computeConfigHash(opts Options) string {
	sig := fmt.Sprintf("v=%s|flags=--license,--copyright,--license-text,--only-findings|ft=%d|maxb=%d",
		FilterRuleVersion, opts.FileTimeoutSec, opts.MaxFileBytes)
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:8])
}

func (c *Client) ScanDirectory(ctx context.Context, workspaceDir, tempOutDir string, opts Options) (*Result, error) {
	if opts.Processes < 1 {
		opts.Processes = 2
	}
	if opts.Processes > 4 {
		opts.Processes = 4
	}
	if opts.BatchSize < 10 {
		opts.BatchSize = 80
	}
	if opts.FileTimeoutSec < 5 {
		opts.FileTimeoutSec = 15
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 2 * 1024 * 1024
	}

	started := time.Now().UTC()
	ver := c.Version(ctx)
	cfgHash := computeConfigHash(opts)

	prog := Progress{
		Status:           "running",
		StartedAt:        started.Format(time.RFC3339),
		LastActivityAt:   started.Format(time.RFC3339),
		CurrentOperation: "Enumerating and classifying workspace files",
		SkippedByReason:  map[string]int{},
		ConfigHash:       cfgHash,
		ScannerVersion:   ver,
		CacheEnabled:     opts.CacheEnabled,
	}
	emit := func() {
		now := time.Now().UTC()
		prog.LastActivityAt = now.Format(time.RFC3339)
		prog.ElapsedMS = now.Sub(started).Milliseconds()
		prog.FilesRemaining = prog.FilesEligible - prog.FilesProcessed
		if prog.FilesRemaining < 0 {
			prog.FilesRemaining = 0
		}
		if opts.ProgressHandler != nil {
			cp := prog
			opts.ProgressHandler(cp)
		}
	}

	emit()

	inv, err := ClassifyWorkspace(workspaceDir, opts.MaxFileBytes)
	if err != nil {
		prog.Status = "failed"
		prog.CurrentOperation = "File enumeration failed"
		emit()
		return nil, fmt.Errorf("enumerate workspace files: %w", err)
	}

	prog.FilesDiscovered = inv.TotalDiscovered
	prog.FilesEligible = len(inv.Eligible)
	prog.FilesSkipped = inv.SkippedCount
	prog.SkippedByReason = inv.SkippedByReason
	prog.CurrentOperation = fmt.Sprintf("Classified %d eligible file(s) out of %d discovered (%d skipped)", len(inv.Eligible), inv.TotalDiscovered, inv.SkippedCount)
	emit()

	res := &Result{
		Version:  ver,
		Progress: prog,
	}
	if len(inv.Eligible) == 0 {
		prog.Status = "completed"
		prog.CurrentOperation = "No eligible source or license files required ScanCode inspection"
		emit()
		res.Progress = prog
		return res, nil
	}

	// Step 1: Lookup valid entries from PostgreSQL content-hash cache
	type cacheEntry struct {
		Det      Detection
		HasError bool
	}
	cacheMap := make(map[string]cacheEntry)
	if opts.CacheEnabled && opts.Pool != nil {
		prog.CurrentOperation = "Checking incremental license cache by content hash"
		emit()
		hashes := make([]string, 0, len(inv.Eligible))
		seenH := make(map[string]bool, len(inv.Eligible))
		for _, fc := range inv.Eligible {
			if !seenH[fc.SHA256] {
				seenH[fc.SHA256] = true
				hashes = append(hashes, fc.SHA256)
			}
		}
		rows, qerr := opts.Pool.Query(ctx, `
			SELECT file_sha256, file_path, spdx_expression, license_key, confidence, evidence_excerpt, copyright_holders, has_errors
			FROM license_file_cache
			WHERE file_sha256 = ANY($1) AND scanner_version = $2 AND config_hash = $3
		`, hashes, ver, cfgHash)
		if qerr == nil {
			for rows.Next() {
				var sha, fpath, spdx, lkey, excerpt string
				var conf float64
				var holdersRaw []byte
				var hasErr bool
				if rows.Scan(&sha, &fpath, &spdx, &lkey, &conf, &excerpt, &holdersRaw, &hasErr) == nil {
					var holders []string
					_ = json.Unmarshal(holdersRaw, &holders)
					cacheMap[sha+"|"+fpath] = cacheEntry{
						Det: Detection{
							FilePath:         fpath,
							SPDXExpression:   spdx,
							LicenseKey:       lkey,
							Confidence:       conf,
							EvidenceExcerpt:  excerpt,
							CopyrightHolders: holders,
							FromCache:        true,
						},
						HasError: hasErr,
					}
				}
			}
			rows.Close()
		}
	}

	// Step 2: Partition into cached vs uncached, and deduplicate identical SHA-256 contents within this scan
	var toScanReps []FileClassification
	repForSHA := make(map[string]FileClassification)
	dupPathsBySHA := make(map[string][]FileClassification)

	for _, fc := range inv.Eligible {
		if ce, ok := cacheMap[fc.SHA256+"|"+fc.RelPath]; ok {
			prog.CacheHits++
			prog.FilesProcessed++
			if ce.HasError {
				prog.ErrorFiles++
			}
			if ce.Det.SPDXExpression != "" || ce.Det.LicenseKey != "" {
				res.Detections = append(res.Detections, ce.Det)
			}
			continue
		}
		if _, exists := repForSHA[fc.SHA256]; exists {
			dupPathsBySHA[fc.SHA256] = append(dupPathsBySHA[fc.SHA256], fc)
			continue
		}
		repForSHA[fc.SHA256] = fc
		toScanReps = append(toScanReps, fc)
	}

	prog.DetectionsFound = len(res.Detections)

	// Build bounded batches respecting both BatchSize and safe CLI arg byte length
	batches := buildBatches(toScanReps, opts.BatchSize, 64*1024)
	prog.BatchesTotal = len(batches)
	if len(batches) == 0 {
		prog.CurrentOperation = fmt.Sprintf("Reused %d cached license result(s); no files required rescanning", prog.CacheHits)
		prog.Status = "completed"
		emit()
		res.Progress = prog
		return res, nil
	}

	prog.CurrentOperation = fmt.Sprintf("Running ScanCode on %d file(s) across %d batch(es) (%d cache hit(s))", len(toScanReps), len(batches), prog.CacheHits)
	emit()

	// Step 3: Execute each batch with process-group termination + periodic heartbeat
	for bi, batch := range batches {
		if ctx.Err() != nil {
			prog.Status = statusFromCtxErr(ctx.Err())
			prog.CurrentOperation = "License inspection interrupted before completing all batches"
			emit()
			res.Progress = prog
			res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			if res.TimedOut {
				res.Warnings = append(res.Warnings, fmt.Sprintf("ScanCode timed out after processing %d of %d eligible file(s); partial detections preserved.", prog.FilesProcessed, prog.FilesEligible))
			}
			return res, ctx.Err()
		}

		prog.CurrentOperation = fmt.Sprintf("Inspecting batch %d of %d (%d files)", bi+1, len(batches), len(batch))
		emit()

		// Periodic heartbeat while ScanCode subprocess runs
		hbDone := make(chan struct{})
		hbCtx, hbCancel := context.WithCancel(ctx)
		go func() {
			defer close(hbDone)
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-t.C:
					emit()
				}
			}
		}()

		outPath := filepath.Join(tempOutDir, fmt.Sprintf("scancode-batch-%d.json", bi+1))
		batchDir := filepath.Join(tempOutDir, fmt.Sprintf("scancode-stage-%d", bi+1))
		if serr := stageBatchDir(batch, batchDir); serr != nil {
			hbCancel()
			<-hbDone
			_ = os.RemoveAll(batchDir)
			return nil, fmt.Errorf("stage scancode batch: %w", serr)
		}
		batchRes, batchErr := c.runBatch(ctx, batch, batchDir, outPath, opts)
		hbCancel()
		<-hbDone

		// Always clean up per-batch staging dir and JSON output promptly
		_ = os.RemoveAll(batchDir)
		_ = os.Remove(outPath)

		if batchErr != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(batchErr, context.DeadlineExceeded) {
				prog.Status = "timed_out"
				prog.CurrentOperation = fmt.Sprintf("Timed out during batch %d of %d", bi+1, len(batches))
				emit()
				res.TimedOut = true
				res.Progress = prog
				res.Warnings = append(res.Warnings, fmt.Sprintf("ScanCode timed out during batch %d/%d (%d/%d eligible files completed); partial license detections were preserved.", bi+1, len(batches), prog.FilesProcessed, prog.FilesEligible))
				return res, context.DeadlineExceeded
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				prog.Status = "cancelled"
				prog.CurrentOperation = "Cancelled by user"
				emit()
				res.Progress = prog
				return res, context.Canceled
			}
			prog.ErrorFiles += len(batch)
			res.Warnings = append(res.Warnings, fmt.Sprintf("ScanCode batch %d/%d encountered an error and was partially skipped.", bi+1, len(batches)))
			prog.BatchesCompleted++
			prog.FilesProcessed += len(batch)
			for _, fc := range batch {
				if dups, ok := dupPathsBySHA[fc.SHA256]; ok {
					prog.ErrorFiles += len(dups)
					prog.FilesProcessed += len(dups)
				}
			}
			emit()
			continue
		}

		// Map detections back to every scanned representative AND duplicate content paths, and persist cache
		for _, fc := range batch {
			det, found := batchRes.byAbs[fc.AbsPath]
			hasErr := batchRes.errByAbs[fc.AbsPath]
			if hasErr {
				prog.ErrorFiles++
			}
			if found && (det.SPDXExpression != "" || det.LicenseKey != "") {
				det.FilePath = fc.RelPath
				res.Detections = append(res.Detections, det)
			}
			c.saveCache(ctx, opts, fc.SHA256, fc.RelPath, ver, cfgHash, det, hasErr)
			prog.FilesProcessed++

			// Apply identical result to intra-scan duplicate files
			if dups, ok := dupPathsBySHA[fc.SHA256]; ok {
				for _, d := range dups {
					prog.DedupHits++
					prog.FilesProcessed++
					if hasErr {
						prog.ErrorFiles++
					}
					var dupDet Detection
					if found && (det.SPDXExpression != "" || det.LicenseKey != "") {
						dupDet = det
						dupDet.FilePath = d.RelPath
						res.Detections = append(res.Detections, dupDet)
					}
					c.saveCache(ctx, opts, d.SHA256, d.RelPath, ver, cfgHash, dupDet, hasErr)
				}
			}
		}

		prog.BatchesCompleted++
		prog.DetectionsFound = len(res.Detections)
		emit()
	}

	var batchFailures int
	if prog.ErrorFiles > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("ScanCode reported partial scan errors on %d file(s).", prog.ErrorFiles))
		batchFailures = prog.ErrorFiles
	}
	if batchFailures >= prog.FilesEligible && prog.FilesEligible > 0 {
		prog.Status = "failed"
		prog.CurrentOperation = fmt.Sprintf("ScanCode failed on all %d eligible file(s)", prog.FilesEligible)
		emit()
		res.Progress = prog
		return res, fmt.Errorf("scancode failed on all %d eligible files", prog.FilesEligible)
	}
	if batchFailures > 0 {
		prog.Status = "incomplete"
	} else {
		prog.Status = "completed"
	}
	prog.CurrentOperation = fmt.Sprintf("Inspected %d eligible file(s) (%d cache hit(s), %d dedup hit(s), %d skipped)", prog.FilesProcessed, prog.CacheHits, prog.DedupHits, prog.FilesSkipped)
	emit()
	res.Progress = prog
	return res, nil
}

type batchOutput struct {
	byAbs    map[string]Detection
	errByAbs map[string]bool
}

func stageBatchDir(batch []FileClassification, stageDir string) error {
	_ = os.RemoveAll(stageDir)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return err
	}
	for _, fc := range batch {
		dst := filepath.Join(stageDir, filepath.FromSlash(fc.RelPath))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		// Prefer instant hardlink (zero copy cost inside same workspace volume), fallback to copy
		if err := os.Link(fc.AbsPath, dst); err != nil {
			src, oerr := os.Open(fc.AbsPath)
			if oerr != nil {
				return oerr
			}
			out, cerr := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if cerr != nil {
				_ = src.Close()
				return cerr
			}
			_, cpyErr := io.Copy(out, src)
			_ = src.Close()
			_ = out.Close()
			if cpyErr != nil {
				return cpyErr
			}
		}
	}
	return nil
}

func (c *Client) runBatch(ctx context.Context, batch []FileClassification, batchDir, outPath string, opts Options) (*batchOutput, error) {
	args := []string{
		"--license",
		"--copyright",
		"--license-text",
		"--only-findings",
		"--strip-root",
		"--quiet",
		"--processes", fmt.Sprintf("%d", opts.Processes),
		"--timeout", fmt.Sprintf("%d", opts.FileTimeoutSec),
		"--json", outPath,
		batchDir,
	}

	var stderr bytes.Buffer
	cmd := exec.Command(c.BinPath, args...)
	cmd.Stderr = &stderr
	// Isolate subprocess group so timeout/cancel kills ALL Python multiprocessing children cleanly
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start scancode batch: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-done
		return nil, ctx.Err()
	}

	if waitErr != nil {
		if _, statErr := os.Stat(outPath); statErr != nil {
			errMsg := strings.TrimSpace(stderr.String())
			if len(errMsg) > 240 {
				errMsg = errMsg[:240]
			}
			errMsg = strings.ReplaceAll(errMsg, batchDir, "<workspace>")
			return nil, fmt.Errorf("scancode batch failed: %w (%s)", waitErr, errMsg)
		}
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("read scancode batch output: %w", err)
	}

	var report struct {
		Files []struct {
			Path                          string `json:"path"`
			Type                          string `json:"type"`
			DetectedLicenseExpression     string `json:"detected_license_expression"`
			DetectedLicenseExpressionSPDX string `json:"detected_license_expression_spdx"`
			LicenseDetections             []struct {
				Matches []struct {
					Score       float64 `json:"score"`
					MatchedText string  `json:"matched_text"`
				} `json:"matches"`
			} `json:"license_detections"`
			Copyrights []struct {
				Copyright string `json:"copyright"`
			} `json:"copyrights"`
			Holders []struct {
				Holder string `json:"holder"`
			} `json:"holders"`
			ScanErrors []string `json:"scan_errors"`
		} `json:"files"`
	}

	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse scancode batch JSON: %w", err)
	}

	// Build rel->abs lookup for reliable path reconciliation across ScanCode's path formatting
	relToAbs := make(map[string]string, len(batch))
	for _, fc := range batch {
		relToAbs[filepath.ToSlash(fc.RelPath)] = fc.AbsPath
	}

	out := &batchOutput{
		byAbs:    make(map[string]Detection),
		errByAbs: make(map[string]bool),
	}
	for _, f := range report.Files {
		if f.Type == "directory" {
			continue
		}
		matchedAbs := resolveReportPath(f.Path, batchDir, relToAbs)
		if matchedAbs == "" {
			continue
		}
		if len(f.ScanErrors) > 0 {
			out.errByAbs[matchedAbs] = true
		}
		spdxExpr := strings.TrimSpace(f.DetectedLicenseExpressionSPDX)
		licKey := strings.TrimSpace(f.DetectedLicenseExpression)
		if spdxExpr == "" && licKey == "" {
			continue
		}

		var bestScore float64
		var excerpt string
		for _, ld := range f.LicenseDetections {
			for _, m := range ld.Matches {
				if m.Score > bestScore {
					bestScore = m.Score
					excerpt = strings.TrimSpace(m.MatchedText)
					if len(excerpt) > 280 {
						excerpt = excerpt[:280] + "..."
					}
				}
			}
		}

		var holders []string
		for _, h := range f.Holders {
			if t := strings.TrimSpace(h.Holder); t != "" {
				holders = appendUnique(holders, t)
			}
		}
		if len(holders) == 0 {
			for _, cp := range f.Copyrights {
				if t := strings.TrimSpace(cp.Copyright); t != "" {
					holders = appendUnique(holders, t)
				}
			}
		}

		out.byAbs[matchedAbs] = Detection{
			SPDXExpression:   spdxExpr,
			LicenseKey:       licKey,
			Confidence:       bestScore,
			EvidenceExcerpt:  excerpt,
			CopyrightHolders: holders,
		}
	}
	return out, nil
}

func resolveReportPath(reportPath, absRoot string, relToAbs map[string]string) string {
	clean := filepath.ToSlash(strings.TrimPrefix(reportPath, "/"))
	if abs, ok := relToAbs[clean]; ok {
		return abs
	}
	// Try matching against absRoot relative path
	if strings.HasPrefix("/"+clean, filepath.ToSlash(absRoot)+"/") {
		rel := strings.TrimPrefix("/"+clean, filepath.ToSlash(absRoot)+"/")
		if abs, ok := relToAbs[rel]; ok {
			return abs
		}
	}
	// ScanCode sometimes prefixes with root folder name(s)
	for rel, abs := range relToAbs {
		if strings.HasSuffix(clean, "/"+rel) || clean == rel {
			return abs
		}
	}
	return ""
}

func (c *Client) saveCache(ctx context.Context, opts Options, sha, relPath, ver, cfgHash string, det Detection, hasErr bool) {
	if !opts.CacheEnabled || opts.Pool == nil || hasErr {
		return
	}
	// Use background-safe short context if parent ctx is expiring? Only cache if parent is still alive.
	if ctx.Err() != nil {
		return
	}
	holdersJSON, _ := json.Marshal(nonNilSlice(det.CopyrightHolders))
	_, _ = opts.Pool.Exec(ctx, `
		INSERT INTO license_file_cache (
			file_sha256, file_path, scanner_version, config_hash,
			spdx_expression, license_key, confidence, evidence_excerpt, copyright_holders, has_errors, cached_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,NOW())
		ON CONFLICT (file_sha256, file_path, scanner_version, config_hash) DO UPDATE SET
			spdx_expression = EXCLUDED.spdx_expression,
			license_key = EXCLUDED.license_key,
			confidence = EXCLUDED.confidence,
			evidence_excerpt = EXCLUDED.evidence_excerpt,
			copyright_holders = EXCLUDED.copyright_holders,
			has_errors = EXCLUDED.has_errors,
			cached_at = NOW()
	`, sha, relPath, ver, cfgHash, det.SPDXExpression, det.LicenseKey, det.Confidence, det.EvidenceExcerpt, string(holdersJSON), hasErr)
}

func buildBatches(files []FileClassification, maxCount, maxArgBytes int) [][]FileClassification {
	var batches [][]FileClassification
	var curr []FileClassification
	currBytes := 0
	for _, fc := range files {
		argLen := len(fc.AbsPath) + 1
		if len(curr) > 0 && (len(curr) >= maxCount || currBytes+argLen > maxArgBytes) {
			batches = append(batches, curr)
			curr = nil
			currBytes = 0
		}
		curr = append(curr, fc)
		currBytes += argLen
	}
	if len(curr) > 0 {
		batches = append(batches, curr)
	}
	return batches
}

func statusFromCtxErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed_out"
	}
	return "cancelled"
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
