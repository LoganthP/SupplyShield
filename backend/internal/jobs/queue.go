package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Job struct {
	ID          string
	ScanID      string
	Attempts    int
	MaxAttempts int
}

type Queue struct {
	pool     *pgxpool.Pool
	workerID string
	lease    time.Duration
}

func NewQueue(pool *pgxpool.Pool, workerID string, lease time.Duration) *Queue {
	return &Queue{
		pool:     pool,
		workerID: workerID,
		lease:    lease,
	}
}

func (q *Queue) Enqueue(ctx context.Context, tx pgx.Tx, scanID string, maxAttempts int) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO scan_jobs (scan_id, status, attempts, max_attempts, next_run_at)
		VALUES ($1, 'queued', 0, $2, NOW())
		ON CONFLICT (scan_id) DO UPDATE SET
			status = 'queued',
			attempts = 0,
			max_attempts = EXCLUDED.max_attempts,
			worker_id = NULL,
			lease_expires_at = NULL,
			heartbeat_at = NULL,
			next_run_at = NOW(),
			last_error = NULL,
			updated_at = NOW()
	`, scanID, maxAttempts)
	return err
}

// Claim atomically claims a queued job or recovers a stale leased job.
func (q *Queue) Claim(ctx context.Context) (*Job, error) {
	leaseUntil := time.Now().UTC().Add(q.lease)
	var j Job
	err := q.pool.QueryRow(ctx, `
		WITH candidate AS (
			SELECT id
			FROM scan_jobs
			WHERE attempts<max_attempts AND EXISTS(SELECT 1 FROM scans WHERE id=scan_jobs.scan_id AND status NOT IN ('completed','completed_with_warnings','cancelled')) AND (
    (status = 'queued' AND next_run_at <= NOW())
				OR (status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at < NOW())
			)
			ORDER BY created_at ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE scan_jobs sj
		SET status = 'running',
			worker_id = $1,
			attempts = sj.attempts + 1,
			lease_expires_at = $2,
			heartbeat_at = NOW(),
			updated_at = NOW()
		FROM candidate
		WHERE sj.id = candidate.id
		RETURNING sj.id, sj.scan_id, sj.attempts, sj.max_attempts
	`, q.workerID, leaseUntil).Scan(&j.ID, &j.ScanID, &j.Attempts, &j.MaxAttempts)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim scan job: %w", err)
	}
	return &j, nil
}

func (q *Queue) Heartbeat(ctx context.Context, jobID string) error {
	leaseUntil := time.Now().UTC().Add(q.lease)
	_, err := q.pool.Exec(ctx, `
		UPDATE scan_jobs
		SET lease_expires_at = $1, heartbeat_at = NOW(), updated_at = NOW()
		WHERE id = $2 AND worker_id = $3 AND status = 'running'
	`, leaseUntil, jobID, q.workerID)
	return err
}

func (q *Queue) Complete(ctx context.Context, jobID, finalStatus string) error {
	_, err := q.pool.Exec(ctx, `
		UPDATE scan_jobs
		SET status = $1, lease_expires_at = NULL, updated_at = NOW()
		WHERE id = $2
	`, finalStatus, jobID)
	return err
}

func (q *Queue) FailOrRetry(ctx context.Context, j *Job, errMsg string) (retrying bool, err error) {
	if j.Attempts < j.MaxAttempts {
		backoff := time.Duration(j.Attempts*10) * time.Second
		nextRun := time.Now().UTC().Add(backoff)
		_, err = q.pool.Exec(ctx, `
			UPDATE scan_jobs
			SET status = 'queued',
				worker_id = NULL,
				lease_expires_at = NULL,
				next_run_at = $1,
				last_error = $2,
				updated_at = NOW()
			WHERE id = $3
		`, nextRun, errMsg, j.ID)
		return err == nil, err
	}
	_, err = q.pool.Exec(ctx, `
		UPDATE scan_jobs
		SET status = 'failed',
			lease_expires_at = NULL,
			last_error = $1,
			updated_at = NOW()
		WHERE id = $2
	`, errMsg, j.ID)
	return false, err
}

func (q *Queue) RecoverStaleScans(ctx context.Context) (int64, error) {
	tag, err := q.pool.Exec(ctx, `
 WITH recovered AS (
 UPDATE scan_jobs j SET status=CASE
 WHEN s.status IN ('completed','completed_with_warnings') THEN 'completed'
 WHEN s.cancel_requested OR s.status='cancelled' THEN 'cancelled'
 WHEN j.attempts<j.max_attempts THEN 'queued' ELSE 'failed' END,
 worker_id=NULL,lease_expires_at=NULL,next_run_at=NOW(),updated_at=NOW(),
 last_error='Recovered after worker lease expiry'
 FROM scans s WHERE j.scan_id=s.id AND ((j.status='running' AND j.lease_expires_at<NOW())
 OR (j.status='queued' AND s.status IN ('completed','completed_with_warnings','cancelled')))
 RETURNING j.scan_id,j.status
 )
 UPDATE scans s SET status=r.status,updated_at=NOW(),
 completed_at=CASE WHEN r.status='queued' THEN NULL ELSE NOW() END,
 error_message=CASE WHEN r.status='failed' THEN 'Worker lease expired. Retry this scan.' ELSE NULL END
 FROM recovered r WHERE r.scan_id=s.id AND s.status NOT IN ('completed','completed_with_warnings','cancelled')
 `)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
