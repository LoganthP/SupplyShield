package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Store struct {
	ArtifactRoot  string
	WorkspaceRoot string
}

func New(artifactRoot, workspaceRoot string) (*Store, error) {
	if err := os.MkdirAll(artifactRoot, 0o750); err != nil {
		return nil, fmt.Errorf("create artifact root: %w", err)
	}
	if err := os.MkdirAll(workspaceRoot, 0o750); err != nil {
		return nil, fmt.Errorf("create workspace root: %w", err)
	}
	return &Store{
		ArtifactRoot:  filepath.Clean(artifactRoot),
		WorkspaceRoot: filepath.Clean(workspaceRoot),
	}, nil
}

func (s *Store) SafeArtifactPath(rel string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("invalid artifact path")
	}
	full := filepath.Join(s.ArtifactRoot, cleaned)
	if !strings.HasPrefix(full, s.ArtifactRoot+string(os.PathSeparator)) && full != s.ArtifactRoot {
		return "", fmt.Errorf("artifact path escapes root")
	}
	return full, nil
}

func (s *Store) SaveArtifact(rel string, data []byte) (fullPath string, hash string, size int64, err error) {
	fullPath, err = s.SafeArtifactPath(rel)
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
	fullPath, err := s.SafeArtifactPath(rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(fullPath)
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
