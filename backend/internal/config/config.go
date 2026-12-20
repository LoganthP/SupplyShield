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
	WorkspaceRoot   string
	ArtifactRoot    string
	MaxUploadBytes  int64
	MaxZipBytes     int64
	MaxExtractBytes int64
	MaxArchiveFiles int
	MaxCompRatio    int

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

func Load() (*Config, error) {
	cfg := &Config{
		AppEnv:             envStr("APP_ENV", "development"),
		LogLevel:           envStr("LOG_LEVEL", "info"),
		HTTPAddr:           envStr("API_LISTEN_ADDR", ":8080"),
		DatabaseURL:        envStr("DATABASE_URL", ""),
		WorkspaceRoot:      envStr("SCAN_WORKSPACE_ROOT", "/var/lib/supplyshield/workspaces"),
		ArtifactRoot:       envStr("ARTIFACT_STORAGE_ROOT", "/var/lib/supplyshield/artifacts"),
		MaxUploadBytes:     int64(envInt("MAX_UPLOAD_SIZE_MB", 50)) * 1024 * 1024,
		MaxZipBytes:        int64(envInt("MAX_ZIP_UPLOAD_SIZE_MB", 128)) * 1024 * 1024,
		MaxExtractBytes:    int64(envInt("MAX_EXTRACTED_SIZE_MB", 200)) * 1024 * 1024,
		MaxArchiveFiles:    envInt("MAX_ARCHIVE_FILES", 10000),
		MaxCompRatio:       envInt("MAX_COMPRESSION_RATIO", 100),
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
	if cfg.WorkerConcurrency < 1 {
		cfg.WorkerConcurrency = 1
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
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
