package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/supplyshield/backend/internal/scanner"
)

const zipPartSize int64 = 8 << 20
const maxStagedZips = 6

// A short-lived capability identifies one sequential upload. Only the API
// holds the file handle. No client-supplied filename becomes a storage path.
type zipUploads struct {
	mu    sync.Mutex
	files map[string]*stagedZip
}

type stagedZip struct {
	file          *os.File
	total, offset int64
	expires       time.Time
	busy          bool
}

func (s *Server) uploadLimits(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]int64{"zip": s.cfg.MaxZipBytes, "sbom": s.cfg.MaxUploadBytes, "part": zipPartSize, "extracted": s.cfg.MaxExtractBytes})
}

func (z *zipUploads) discard(id string) {
	f := z.files[id]
	delete(z.files, id)
	f.file.Close()
	os.Remove(f.file.Name())
}

func (z *zipUploads) expire(id string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	f := z.files[id]
	if f == nil {
		return
	}
	if f.busy || time.Now().Before(f.expires) {
		time.AfterFunc(time.Minute, func() { z.expire(id) })
		return
	}
	z.discard(id)
}

func (z *zipUploads) begin(id string, total, offset int64) (string, *stagedZip, int) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if id == "" {
		if offset != 0 {
			return "", nil, 409
		}
		if len(z.files) >= maxStagedZips {
			return "", nil, 429
		}
		f, err := os.CreateTemp("", "supplyshield-zip-*")
		if err != nil {
			return "", nil, 500
		}
		// Linux keeps the open descriptor alive and reclaims it even on process exit.
		_ = os.Remove(f.Name())
		id = uuid.NewString()
		if z.files == nil {
			z.files = make(map[string]*stagedZip)
		}
		z.files[id] = &stagedZip{file: f, total: total}
		time.AfterFunc(10*time.Minute, func() { z.expire(id) })
	}
	f := z.files[id]
	if f == nil {
		return "", nil, 410
	}
	if f.busy || f.total != total || f.offset != offset {
		return "", nil, 409
	}
	f.busy = true
	return id, f, 0
}

func (s *Server) uploadZipPart(w http.ResponseWriter, r *http.Request) {
	total, e1 := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	offset, e2 := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if e1 != nil || e2 != nil || total < 4 || offset < 0 || offset >= total {
		writeError(w, 400, "Invalid ZIP size or offset.")
		return
	}
	if total > s.cfg.MaxZipBytes {
		writeError(w, 413, fmt.Sprintf("ZIP exceeds the %d MiB limit.", s.cfg.MaxZipBytes>>20))
		return
	}
	expected := min(zipPartSize, total-offset)
	if r.ContentLength >= 0 && r.ContentLength != expected {
		writeError(w, 400, "Incorrect ZIP part length.")
		return
	}
	id, f, status := s.uploads.begin(r.Header.Get("X-Upload-ID"), total, offset)
	if status != 0 {
		msg := "ZIP upload expired or out of sequence. Select the file again."
		if status == 429 {
			msg = "Too many uploads in progress. Please retry later."
		}
		if status == 500 {
			msg = "Temporary upload storage unavailable."
		}
		writeError(w, status, msg)
		return
	}
	body := http.MaxBytesReader(w, r.Body, expected)
	n, err := io.Copy(f.file, body)
	valid := err == nil && n == expected
	if valid && offset == 0 {
		var header [4]byte
		_, err = f.file.ReadAt(header[:], 0)
		valid = err == nil && scanner.IsZipMagic(header[:])
	}
	s.uploads.mu.Lock()
	if !valid {
		s.uploads.discard(id)
		s.uploads.mu.Unlock()
		writeError(w, 400, "The ZIP signature is invalid or the upload was interrupted.")
		return
	}
	f.offset += n
	f.expires = time.Now().Add(10 * time.Minute)
	f.busy = false
	s.uploads.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": id, "received": offset + n})
}

func (z *zipUploads) take(id string) (*os.File, int64, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	f := z.files[id]
	if f == nil || f.busy || f.total != f.offset || time.Now().After(f.expires) {
		return nil, 0, fmt.Errorf("ZIP upload incomplete or expired. Please retry.")
	}
	if _, err := f.file.Seek(0, io.SeekStart); err != nil {
		z.discard(id)
		return nil, 0, fmt.Errorf("ZIP staging failed. Please retry.")
	}
	delete(z.files, id)
	return f.file, f.total, nil
}
