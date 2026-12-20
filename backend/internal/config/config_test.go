package config

import "testing"

func TestConfigRenderPortAndModes(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:pass@db.example.com:5432/app?sslmode=require")
	t.Setenv("API_LISTEN_ADDR", "")
	t.Setenv("PORT", "10000")
	t.Setenv("SCAN_MODE", "lite")
	t.Setenv("EMBEDDED_WORKER", "")
	t.Setenv("STORAGE_BACKEND", "local")
	t.Setenv("APP_ENV", "production")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://supplyshield-web.onrender.com/")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.HTTPAddr != "0.0.0.0:10000" {
		t.Fatalf("expected 0.0.0.0:10000, got %q", cfg.HTTPAddr)
	}
	if !cfg.EmbeddedWorker || cfg.WorkerConcurrency != 1 {
		t.Fatalf("expected embedded sequential worker in lite mode, got embedded=%v conc=%d", cfg.EmbeddedWorker, cfg.WorkerConcurrency)
	}
	if len(cfg.CORSAllowedOrigins) != 1 || cfg.CORSAllowedOrigins[0] != "https://supplyshield-web.onrender.com" {
		t.Fatalf("expected normalized CORS origin, got %v", cfg.CORSAllowedOrigins)
	}

	// API_LISTEN_ADDR override takes precedence over PORT
	t.Setenv("API_LISTEN_ADDR", "127.0.0.1:9090")
	cfg2, err := Load()
	if err != nil || cfg2.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("expected override 127.0.0.1:9090, got %q (err=%v)", cfg2.HTTPAddr, err)
	}
}

func TestConfigValidationErrors(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for missing DATABASE_URL")
	}

	t.Setenv("DATABASE_URL", "postgres://u:p@h/db")
	t.Setenv("APP_ENV", "production")
	t.Setenv("CORS_ALLOWED_ORIGINS", "*")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for wildcard CORS in production")
	}

	t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com")
	t.Setenv("STORAGE_BACKEND", "r2")
	t.Setenv("R2_ACCESS_KEY_ID", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for missing R2 credentials")
	}

	t.Setenv("R2_ACCESS_KEY_ID", "k")
	t.Setenv("R2_SECRET_ACCESS_KEY", "s")
	t.Setenv("R2_BUCKET", "b")
	t.Setenv("R2_ACCOUNT_ID", "acct")
	if _, err := Load(); err != nil {
		t.Fatalf("expected valid R2 config, got %v", err)
	}
}
