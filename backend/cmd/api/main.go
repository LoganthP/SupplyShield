package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/supplyshield/backend/internal/api"
	"github.com/supplyshield/backend/internal/config"
	"github.com/supplyshield/backend/internal/database"
	"github.com/supplyshield/backend/internal/jobs"
	"github.com/supplyshield/backend/internal/logging"
	"github.com/supplyshield/backend/internal/scanner"
	"github.com/supplyshield/backend/internal/storage"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	logger := logging.New(cfg.LogLevel)
	logger.Info("starting SupplyShield API", "config", cfg.SafeSummary())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := database.ConnectWithOptions(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, logger)
	if err != nil {
		logger.Error("database connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := database.Migrate(ctx, pool, logger); err != nil {
		logger.Error("database migration failed", "error", err)
		os.Exit(1)
	}

	store, err := storage.NewWithBackend(storage.BackendConfig{
		Backend:       cfg.StorageBackend,
		ArtifactRoot:  cfg.ArtifactRoot,
		WorkspaceRoot: cfg.WorkspaceRoot,
		R2: storage.R2Config{
			AccountID:       cfg.R2AccountID,
			AccessKeyID:     cfg.R2AccessKeyID,
			SecretAccessKey: cfg.R2SecretAccessKey,
			Bucket:          cfg.R2Bucket,
			Endpoint:        cfg.R2Endpoint,
			PublicBaseURL:   cfg.R2PublicBaseURL,
			Prefix:          cfg.R2Prefix,
		},
	})
	if err != nil {
		logger.Error("storage initialization failed", "error", err)
		os.Exit(1)
	}
	if cleaned := store.CleanupExpiredWorkspaces(2 * time.Hour); cleaned > 0 {
		logger.Info("cleaned stale ephemeral scan workspaces", "count", cleaned)
	}

	var workerWG sync.WaitGroup
	if cfg.EmbeddedWorker {
		hostname, _ := os.Hostname()
		workerID := fmt.Sprintf("embedded-%s-%d", hostname, os.Getpid())
		queue := jobs.NewQueue(pool, workerID, cfg.WorkerLease)
		orch := scanner.NewOrchestrator(pool, cfg, store, logger)
		if recovered, rerr := queue.RecoverStaleScans(ctx); rerr == nil && recovered > 0 {
			logger.Info("recovered stale scan jobs on startup", "count", recovered)
		}
		logger.Info("embedded sequential scan runner enabled", "scan_mode", cfg.ScanMode, "worker_id", workerID)
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			ticker := time.NewTicker(cfg.WorkerPollEvery)
			defer ticker.Stop()
			for {
				_, _ = queue.RecoverStaleScans(ctx)
				job, err := queue.Claim(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					logger.Warn("embedded worker claim error", "error", err)
				} else if job != nil {
					logger.Info("embedded worker processing scan", "scan_id", job.ScanID, "attempt", job.Attempts, "scan_mode", cfg.ScanMode)
					jobCtx, cancelJob := context.WithTimeout(ctx, cfg.ScanTimeout)
					hbDone := make(chan struct{})
					go func() {
						hbTicker := time.NewTicker(max(5*time.Second, cfg.WorkerLease/3))
						defer hbTicker.Stop()
						defer close(hbDone)
						for {
							select {
							case <-jobCtx.Done():
								return
							case <-hbTicker.C:
								_ = queue.Heartbeat(ctx, job.ID)
								_, _ = pool.Exec(ctx, `UPDATE scans SET last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1 AND status NOT IN ('completed','completed_with_warnings','failed','cancelled')`, job.ScanID)
							}
						}
					}()
					status, runErr := orch.RunScan(jobCtx, job.ScanID)
					if jobCtx.Err() == context.DeadlineExceeded {
						status = "failed"
						runErr = context.DeadlineExceeded
					}
					cancelJob()
					<-hbDone
					switch {
					case status == "cancelled":
						_ = queue.Complete(ctx, job.ID, "cancelled")
					case runErr == nil && (status == "completed" || status == "completed_with_warnings"):
						_ = queue.Complete(ctx, job.ID, "completed")
					default:
						msg := "scan failed"
						if runErr != nil {
							msg = runErr.Error()
						}
						retrying, _ := queue.FailOrRetry(ctx, job, msg)
						_, _ = pool.Exec(ctx, `UPDATE scans SET status=CASE WHEN $2 THEN 'queued' ELSE 'failed' END, completed_at=CASE WHEN $2 THEN NULL ELSE NOW() END, error_message=CASE WHEN $2 THEN NULL ELSE COALESCE(error_message,'Scan interrupted or timed out.') END WHERE id=$1 AND status NOT IN ('completed','completed_with_warnings','cancelled')`, job.ScanID, retrying)
						logger.Warn("embedded scan job failed", "scan_id", job.ScanID, "retrying", retrying, "error", msg)
					}
					continue
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	srvHandler := api.NewServer(pool, cfg, store, logger)
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srvHandler.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      0, // Allow long-lived SSE streams
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		logger.Info("SupplyShield API listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("HTTP server error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down SupplyShield API gracefully")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	workerWG.Wait()
}
