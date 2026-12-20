package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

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

	hostname, _ := os.Hostname()
	workerID := fmt.Sprintf("worker-%s-%d", hostname, os.Getpid())
	queue := jobs.NewQueue(pool, workerID, cfg.WorkerLease)
	orch := scanner.NewOrchestrator(pool, cfg, store, logger)

	if recovered, rerr := queue.RecoverStaleScans(ctx); rerr == nil && recovered > 0 {
		logger.Info("recovered stale scan jobs on startup", "count", recovered)
	}

	logger.Info("SupplyShield worker started", "worker_id", workerID, "concurrency", cfg.WorkerConcurrency)

	var wg sync.WaitGroup
	for i := 0; i < cfg.WorkerConcurrency; i++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			ticker := time.NewTicker(cfg.WorkerPollEvery)
			defer ticker.Stop()

			for {
				if slot == 0 {
					if _, e := queue.RecoverStaleScans(ctx); e != nil {
						logger.Warn("Lease recovery failed")
					}
				}
				job, err := queue.Claim(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					logger.Warn("failed claiming job", "slot", slot, "error", err)
				} else if job != nil {
					logger.Info("processing scan job", "slot", slot, "scan_id", job.ScanID, "attempt", job.Attempts)

					jobCtx, cancelJob := context.WithTimeout(ctx, cfg.ScanTimeout)
					hbDone := make(chan struct{})
					go func() {
						hbTicker := time.NewTicker(cfg.WorkerLease / 3)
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
						logger.Warn("scan job failed", "scan_id", job.ScanID, "retrying", retrying, "error", msg)
					}
					continue
				}

				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}(i + 1)
	}

	<-ctx.Done()
	logger.Info("shutting down SupplyShield worker gracefully")
	wg.Wait()
}
