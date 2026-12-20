package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	AppEnv          string
	LogLevel        string
	HTTPAddr        string
	DatabaseURL     string
	DBMaxConns      int32
	DBMinConns      int32
	WorkspaceRoot   string
	ArtifactRoot    string
	MaxUploadBytes  int64
	MaxZipBytes     int64
	MaxExtractBytes int64
	MaxArchiveFiles int
	MaxCompRatio    int

	// Operating mode: "full" (external worker + Syft/OSV-Scanner/ScanCode) or
	// "lite" (resource-bounded manifest parsing + OSV.dev API for Render Free).
	ScanMode          string
	EmbeddedWorker    bool
	WorkerConcurrency int
	WorkerPollEvery   time.Duration
	WorkerLease       time.Duration
	ScanTimeout       time.Duration
	PrepareTimeout    time.Duration
	SyftTimeout       time.Duration
	OSVStageTimeout   time.Duration
	ScanCodeTimeout   time.Duration
	ScanCodeProcesses int
	ScanCodeBatchSize int
	ScanCodeFileTime  int
	ScanCodeMaxBytes  int64
	ScanCodeCache     bool
	MaxScanRetries    int

	// Artifact storage backend: "local" (dev/Docker) or "r2" (Cloudflare R2 S3-compatible).
	StorageBackend    string
	R2AccountID       string
	R2AccessKeyID     string
	R2SecretAccessKey string
	R2Bucket          string
	R2Endpoint        string
	R2PublicBaseURL   string
	R2Prefix          string

	OSVAPIBaseURL    string
	OSVAPITimeout    time.Duration
	OSVCacheTTL      time.Duration
	GitHubAPIBaseURL string
	GitHubToken      string

	OSVScannerBin string
	SyftBin       string
	ScanCodeBin   string

	CORSAllowedOrigins []string
	RateLimitPerMinute int
}

func resolveHTTPAddr() string {
	// Explicit override always wins.
	if addr := strings.TrimSpace(os.Getenv("API_LISTEN_ADDR")); addr != "" {
		return addr
	}
	// Honor Render's dynamically assigned PORT on 0.0.0.0.
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		if strings.Contains(port, ":") {
			return port
		}
		return "0.0.0.0:" + port
	}
	return ":8080"
}

func Load() (*Config, error) {
	scanMode := strings.ToLower(envStr("SCAN_MODE", "full"))
	if scanMode != "full" && scanMode != "lite" {
		return nil, fmt.Errorf("SCAN_MODE must be 'full' or 'lite', got %q", scanMode)
	}
	defaultMaxConns := 20
	defaultMinConns := 2
	if scanMode == "lite" {
		defaultMaxConns = 8
		defaultMinConns = 1
	}

	storageBackend := strings.ToLower(envStr("STORAGE_BACKEND", "local"))
	if storageBackend != "local" && storageBackend != "r2" {
		return nil, fmt.Errorf("STORAGE_BACKEND must be 'local' or 'r2', got %q", storageBackend)
	}

	cfg := &Config{
		AppEnv:             strings.ToLower(envStr("APP_ENV", "development")),
		LogLevel:           envStr("LOG_LEVEL", "info"),
		HTTPAddr:           resolveHTTPAddr(),
		DatabaseURL:        envStr("DATABASE_URL", ""),
		DBMaxConns:         int32(envInt("DB_MAX_CONNS", defaultMaxConns)),
		DBMinConns:         int32(envInt("DB_MIN_CONNS", defaultMinConns)),
		WorkspaceRoot:      envStr("SCAN_WORKSPACE_ROOT", defaultWorkspaceRoot(scanMode)),
		ArtifactRoot:       envStr("ARTIFACT_STORAGE_ROOT", defaultArtifactRoot(scanMode)),
		MaxUploadBytes:     int64(envInt("MAX_UPLOAD_SIZE_MB", 50)) * 1024 * 1024,
		MaxZipBytes:        int64(envInt("MAX_ZIP_UPLOAD_SIZE_MB", 128)) * 1024 * 1024,
		MaxExtractBytes:    int64(envInt("MAX_EXTRACTED_SIZE_MB", 200)) * 1024 * 1024,
		MaxArchiveFiles:    envInt("MAX_ARCHIVE_FILES", 10000),
		MaxCompRatio:       envInt("MAX_COMPRESSION_RATIO", 100),
		ScanMode:           scanMode,
		EmbeddedWorker:     envBool("EMBEDDED_WORKER", scanMode == "lite"),
		WorkerConcurrency:  envInt("WORKER_CONCURRENCY", 1),
		WorkerPollEvery:    time.Duration(envInt("WORKER_POLL_INTERVAL_SECONDS", 2)) * time.Second,
		WorkerLease:        time.Duration(envInt("WORKER_LEASE_SECONDS", 120)) * time.Second,
		ScanTimeout:        time.Duration(envInt("SCAN_TIMEOUT_SECONDS", 900)) * time.Second,
		PrepareTimeout:     time.Duration(envInt("PREPARE_STAGE_TIMEOUT_SECONDS", 120)) * time.Second,
		SyftTimeout:        time.Duration(envInt("SYFT_STAGE_TIMEOUT_SECONDS", 120)) * time.Second,
		OSVStageTimeout:    time.Duration(envInt("OSV_STAGE_TIMEOUT_SECONDS", 180)) * time.Second,
		ScanCodeTimeout:    time.Duration(envInt("SCANCODE_TIMEOUT_SECONDS", 180)) * time.Second,
		ScanCodeProcesses:  envInt("SCANCODE_PROCESSES", 2),
		ScanCodeBatchSize:  envInt("SCANCODE_BATCH_SIZE", 200),
		ScanCodeFileTime:   envInt("SCANCODE_FILE_TIMEOUT_SECONDS", 15),
		ScanCodeMaxBytes:   int64(envInt("SCANCODE_MAX_FILE_KB", 2048)) * 1024,
		ScanCodeCache:      envBool("SCANCODE_CACHE_ENABLED", true),
		MaxScanRetries:     envInt("MAX_SCAN_RETRIES", 2),
		StorageBackend:     storageBackend,
		R2AccountID:        envStr("R2_ACCOUNT_ID", ""),
		R2AccessKeyID:      envStr("R2_ACCESS_KEY_ID", ""),
		R2SecretAccessKey:  envStr("R2_SECRET_ACCESS_KEY", ""),
		R2Bucket:           envStr("R2_BUCKET", ""),
		R2Endpoint:         strings.TrimRight(envStr("R2_ENDPOINT", ""), "/"),
		R2PublicBaseURL:    strings.TrimRight(envStr("R2_PUBLIC_BASE_URL", ""), "/"),
		R2Prefix:           strings.Trim(envStr("R2_PREFIX", ""), "/"),
		OSVAPIBaseURL:      strings.TrimRight(envStr("OSV_API_BASE_URL", "https://api.osv.dev"), "/"),
		OSVAPITimeout:      time.Duration(envInt("OSV_API_TIMEOUT_SECONDS", 15)) * time.Second,
		OSVCacheTTL:        time.Duration(envInt("OSV_CACHE_TTL_HOURS", 24)) * time.Hour,
		GitHubAPIBaseURL:   strings.TrimRight(envStr("GITHUB_API_BASE_URL", "https://api.github.com"), "/"),
		GitHubToken:        envStr("GITHUB_TOKEN", ""),
		OSVScannerBin:      envStr("OSV_SCANNER_BIN", "/usr/local/bin/osv-scanner"),
		SyftBin:            envStr("SYFT_BIN", "/usr/local/bin/syft"),
		ScanCodeBin:        envStr("SCANCODE_BIN", "/opt/scancode-venv/bin/scancode"),
		CORSAllowedOrigins: splitCSV(envStr("CORS_ALLOWED_ORIGINS", "http://localhost:8082,http://127.0.0.1:8082")),
		RateLimitPerMinute: envInt("RATE_LIMIT_REQUESTS_PER_MINUTE", 180),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.StorageBackend == "r2" {
		if cfg.R2AccessKeyID == "" {
			return nil, fmt.Errorf("R2_ACCESS_KEY_ID is required when STORAGE_BACKEND=r2")
		}
		if cfg.R2SecretAccessKey == "" {
			return nil, fmt.Errorf("R2_SECRET_ACCESS_KEY is required when STORAGE_BACKEND=r2")
		}
		if cfg.R2Bucket == "" {
			return nil, fmt.Errorf("R2_BUCKET is required when STORAGE_BACKEND=r2")
		}
		if cfg.R2Endpoint == "" && cfg.R2AccountID == "" {
			return nil, fmt.Errorf("R2_ENDPOINT or R2_ACCOUNT_ID is required when STORAGE_BACKEND=r2")
		}
	}
	if cfg.AppEnv == "production" {
		for _, o := range cfg.CORSAllowedOrigins {
			if o == "*" {
				return nil, fmt.Errorf("wildcard '*' is not allowed in CORS_ALLOWED_ORIGINS in production")
			}
		}
	}
	// Embedded free-tier worker must stay strictly sequential (memory safety).
	if cfg.ScanMode == "lite" || cfg.WorkerConcurrency < 1 {
		cfg.WorkerConcurrency = 1
	}
	if cfg.DBMaxConns < 1 {
		cfg.DBMaxConns = 1
	}
	if cfg.DBMinConns < 0 || cfg.DBMinConns > cfg.DBMaxConns {
		cfg.DBMinConns = 0
	}
	if cfg.MaxUploadBytes < 1024*1024 {
		cfg.MaxUploadBytes = 1024 * 1024
	}
	if cfg.MaxZipBytes < 1<<20 {
		return nil, fmt.Errorf("MAX_ZIP_UPLOAD_SIZE_MB must be positive")
	}
	if cfg.ScanCodeProcesses < 1 {
		cfg.ScanCodeProcesses = 1
	} else if cfg.ScanCodeProcesses > 4 {
		cfg.ScanCodeProcesses = 4
	}
	if cfg.ScanCodeBatchSize < 10 {
		cfg.ScanCodeBatchSize = 10
	} else if cfg.ScanCodeBatchSize > 500 {
		cfg.ScanCodeBatchSize = 500
	}
	if cfg.ScanCodeFileTime < 5 {
		cfg.ScanCodeFileTime = 5
	}
	return cfg, nil
}

func defaultWorkspaceRoot(scanMode string) string {
	if scanMode == "lite" {
		return "/tmp/supplyshield/workspaces"
	}
	return "/var/lib/supplyshield/workspaces"
}

func defaultArtifactRoot(scanMode string) string {
	if scanMode == "lite" {
		return "/tmp/supplyshield/artifacts"
	}
	return "/var/lib/supplyshield/artifacts"
}

// SafeSummary returns non-sensitive runtime diagnostics for startup logging.
func (c *Config) SafeSummary() map[string]any {
	return map[string]any{
		"env":                  c.AppEnv,
		"http_addr":            c.HTTPAddr,
		"scan_mode":            c.ScanMode,
		"embedded_worker":      c.EmbeddedWorker,
		"worker_concurrency":   c.WorkerConcurrency,
		"storage_backend":      c.StorageBackend,
		"db_max_conns":         c.DBMaxConns,
		"max_zip_mb":           c.MaxZipBytes >> 20,
		"max_upload_mb":        c.MaxUploadBytes >> 20,
		"cors_origins_count":   len(c.CORSAllowedOrigins),
		"github_token_present": c.GitHubToken != "",
		"r2_bucket_configured": c.R2Bucket != "",
	}
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimRight(strings.TrimSpace(p), "/"); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
