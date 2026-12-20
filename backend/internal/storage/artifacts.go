package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type BackendConfig struct {
	Backend       string // "local" or "r2"
	ArtifactRoot  string
	WorkspaceRoot string
	R2            R2Config
}

type Store struct {
	Backend       string
	ArtifactRoot  string
	WorkspaceRoot string
	r2            *R2Client
}

// New initializes a local-filesystem Store (default for development and testing).
func New(artifactRoot, workspaceRoot string) (*Store, error) {
	return NewWithBackend(BackendConfig{
		Backend:       "local",
		ArtifactRoot:  artifactRoot,
		WorkspaceRoot: workspaceRoot,
	})
}

// NewWithBackend initializes either a local or Cloudflare R2 artifact store.
// WorkspaceRoot is always local ephemeral storage used solely during active scans.
func NewWithBackend(cfg BackendConfig) (*Store, error) {
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend == "" {
		backend = "local"
	}
	if err := os.MkdirAll(cfg.WorkspaceRoot, 0o750); err != nil {
		return nil, fmt.Errorf("create workspace root: %w", err)
	}
	s := &Store{
		Backend:       backend,
		WorkspaceRoot: filepath.Clean(cfg.WorkspaceRoot),
	}
	switch backend {
	case "local":
		if err := os.MkdirAll(cfg.ArtifactRoot, 0o750); err != nil {
			return nil, fmt.Errorf("create artifact root: %w", err)
		}
		s.ArtifactRoot = filepath.Clean(cfg.ArtifactRoot)
	case "r2":
		client, err := NewR2Client(cfg.R2)
		if err != nil {
			return nil, fmt.Errorf("initialize Cloudflare R2 storage: %w", err)
		}
		s.r2 = client
		if cfg.ArtifactRoot != "" {
			s.ArtifactRoot = filepath.Clean(cfg.ArtifactRoot)
		}
	default:
		return nil, fmt.Errorf("unsupported STORAGE_BACKEND %q (expected 'local' or 'r2')", backend)
	}
	return s, nil
}

func (s *Store) BackendName() string {
	return s.Backend
}

func (s *Store) SafeArtifactPath(rel string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("invalid artifact path")
	}
	if s.ArtifactRoot == "" {
		return "", fmt.Errorf("local artifact root is not configured for backend %s", s.Backend)
	}
	full := filepath.Join(s.ArtifactRoot, cleaned)
	if !strings.HasPrefix(full, s.ArtifactRoot+string(os.PathSeparator)) && full != s.ArtifactRoot {
		return "", fmt.Errorf("artifact path escapes root")
	}
	return full, nil
}

func (s *Store) SaveArtifact(rel string, data []byte) (fullPath string, hash string, size int64, err error) {
	return s.SaveArtifactWithType(rel, data, inferContentType(rel))
}

func (s *Store) SaveArtifactWithType(rel string, data []byte, contentType string) (savedRel string, hash string, size int64, err error) {
	if err := validateContentType(contentType); err != nil {
		return "", "", 0, err
	}
	if s.Backend == "r2" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		h, err := s.r2.PutObject(ctx, rel, data, contentType, map[string]string{
			"app": "supplyshield",
		})
		if err != nil {
			return "", "", 0, err
		}
		return rel, h, int64(len(data)), nil
	}
	fullPath, err := s.SafeArtifactPath(rel)
	if err != nil {
		return "", "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		return "", "", 0, err
	}
	if err := os.WriteFile(fullPath, data, 0o640); err != nil {
		return "", "", 0, err
	}
	sum := sha256.Sum256(data)
	return rel, hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func (s *Store) SaveArtifactStream(rel string, r io.Reader, maxBytes int64) (savedRel string, hash string, size int64, err error) {
	contentType := inferContentType(rel)
	if s.Backend == "r2" {
		// Buffer into a temporary local file to bound RAM usage while enforcing maxBytes & SHA-256
		tmp, err := os.CreateTemp(s.WorkspaceRoot, "upload-*")
		if err != nil {
			return "", "", 0, err
		}
		tmpName := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}()
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, maxBytes+1))
		if err != nil {
			return "", "", 0, err
		}
		if n > maxBytes {
			return "", "", 0, fmt.Errorf("file exceeds maximum allowed size of %d bytes", maxBytes)
		}
		data, err := os.ReadFile(tmpName)
		if err != nil {
			return "", "", 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		if _, err := s.r2.PutObject(ctx, rel, data, contentType, map[string]string{
			"app":    "supplyshield",
			"sha256": hex.EncodeToString(h.Sum(nil)),
		}); err != nil {
			return "", "", 0, err
		}
		return rel, hex.EncodeToString(h.Sum(nil)), n, nil
	}

	fullPath, err := s.SafeArtifactPath(rel)
	if err != nil {
		return "", "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		return "", "", 0, err
	}
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()

	h := sha256.New()
	limited := io.LimitReader(r, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		_ = os.Remove(fullPath)
		return "", "", 0, err
	}
	if n > maxBytes {
		_ = os.Remove(fullPath)
		return "", "", 0, fmt.Errorf("file exceeds maximum allowed size of %d bytes", maxBytes)
	}
	return rel, hex.EncodeToString(h.Sum(nil)), n, nil
}

func (s *Store) ReadArtifact(rel string) ([]byte, error) {
	if s.Backend == "r2" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		return s.r2.GetObject(ctx, rel)
	}
	fullPath, err := s.SafeArtifactPath(rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(fullPath)
}

// DownloadToFile fetches an artifact to destPath (inside a scan workspace) without duplicating local files.
func (s *Store) DownloadToFile(ctx context.Context, rel, destPath string) (string, error) {
	if s.Backend == "local" {
		return s.SafeArtifactPath(rel)
	}
	rc, err := s.r2.GetObjectStream(ctx, rel)
	if err != nil {
		return "", err
	}
	defer rc.Close()

	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, rc); err != nil {
		_ = f.Close()
		_ = os.Remove(destPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(destPath)
		return "", err
	}
	return destPath, nil
}

func (s *Store) DeleteArtifact(ctx context.Context, rel string) error {
	if s.Backend == "r2" {
		return s.r2.DeleteObject(ctx, rel)
	}
	fullPath, err := s.SafeArtifactPath(rel)
	if err != nil {
		return err
	}
	if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// PresignGet returns a presigned download URL for R2-backed artifacts, or empty string for local storage.
func (s *Store) PresignGet(rel string, ttl time.Duration) (string, error) {
	if s.Backend != "r2" || s.r2 == nil {
		return "", nil
	}
	return s.r2.PresignGet(rel, ttl)
}

func (s *Store) CheckReady(ctx context.Context) error {
	if s.Backend == "r2" {
		return s.r2.CheckBucket(ctx)
	}
	info, err := os.Stat(s.ArtifactRoot)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("local artifact directory unavailable")
	}
	return nil
}

func (s *Store) CreateWorkspace(scanID string) (string, error) {
	safeID := filepath.Base(scanID)
	if safeID == "." || safeID == ".." || strings.ContainsAny(safeID, `/\`) {
		return "", fmt.Errorf("invalid scan id")
	}
	dir := filepath.Join(s.WorkspaceRoot, safeID)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func (s *Store) CleanupWorkspace(dir string) {
	if dir == "" {
		return
	}
	cleaned := filepath.Clean(dir)
	if strings.HasPrefix(cleaned, s.WorkspaceRoot+string(os.PathSeparator)) {
		_ = os.RemoveAll(cleaned)
	}
}

// CleanupExpiredWorkspaces removes stale ephemeral workspaces left behind after crashes.
func (s *Store) CleanupExpiredWorkspaces(maxAge time.Duration) int {
	entries, err := os.ReadDir(s.WorkspaceRoot)
	if err != nil {
		return 0
	}
	removed := 0
	cutoff := time.Now().Add(-maxAge)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		target := filepath.Join(s.WorkspaceRoot, e.Name())
		if os.RemoveAll(target) == nil {
			removed++
		}
	}
	return removed
}
