package storage

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestR2StorageLifecycle(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	authSeen := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		authSeen = r.Header.Get("Authorization")
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	wsDir := t.TempDir()
	store, err := NewWithBackend(BackendConfig{
		Backend:       "r2",
		WorkspaceRoot: wsDir,
		R2: R2Config{
			AccountID:       "acct123",
			AccessKeyID:     "testkey",
			SecretAccessKey: "testsecret",
			Bucket:          "supplyshield-test",
			Endpoint:        srv.URL,
			Timeout:         5 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("NewWithBackend: %v", err)
	}
	if err := store.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady: %v", err)
	}

	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	rel, hash, sz, err := store.SaveArtifact("scans/abc/sbom.cdx.json", payload)
	if err != nil {
		t.Fatalf("SaveArtifact: %v", err)
	}
	if rel != "scans/abc/sbom.cdx.json" || sz != int64(len(payload)) || len(hash) != 64 {
		t.Fatalf("unexpected save metadata: rel=%s size=%d hash=%s", rel, sz, hash)
	}
	if !strings.HasPrefix(authSeen, "AWS4-HMAC-SHA256 Credential=testkey/") {
		t.Fatalf("missing SigV4 authorization header: %q", authSeen)
	}

	got, err := store.ReadArtifact(rel)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ReadArtifact mismatch: err=%v got=%q", err, string(got))
	}

	dest := filepath.Join(wsDir, "dl.json")
	if _, err := store.DownloadToFile(context.Background(), rel, dest); err != nil {
		t.Fatalf("DownloadToFile: %v", err)
	}
	fileBytes, _ := os.ReadFile(dest)
	if !bytes.Equal(fileBytes, payload) {
		t.Fatalf("DownloadToFile content mismatch")
	}

	presigned, err := store.PresignGet(rel, 5*time.Minute)
	if err != nil || !strings.Contains(presigned, "X-Amz-Signature=") || !strings.Contains(presigned, "X-Amz-Expires=300") {
		t.Fatalf("unexpected presigned url: %q err=%v", presigned, err)
	}

	if err := store.DeleteArtifact(context.Background(), rel); err != nil {
		t.Fatalf("DeleteArtifact: %v", err)
	}
	if _, err := store.ReadArtifact(rel); err == nil {
		t.Fatalf("expected error reading deleted object")
	}
}

func TestR2ValidationAndSecurity(t *testing.T) {
	if _, err := NewR2Client(R2Config{}); err == nil {
		t.Fatal("expected error for missing R2 credentials")
	}
	if err := validateContentType("application/x-executable"); err == nil {
		t.Fatal("expected error for disallowed content type")
	}
	store, err := New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SafeArtifactPath("../../etc/passwd"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}
