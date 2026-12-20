package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/supplyshield/backend/internal/config"
)

func TestStagedZip(t *testing.T) {
	s := &Server{cfg: &config.Config{MaxZipBytes: 128 << 20}}
	send := func(size, offset int64, id string, body []byte, status int) string {
		t.Helper()
		r := httptest.NewRequest("POST", fmt.Sprintf("/api/uploads/zip?size=%d&offset=%d", size, offset), bytes.NewReader(body))
		r.Header.Set("X-Upload-ID", id)
		w := httptest.NewRecorder()
		s.uploadZipPart(w, r)
		if w.Code != status {
			t.Fatalf("expected %d, got %d: %s", status, w.Code, w.Body.String())
		}
		var reply struct{ ID string }
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		return reply.ID
	}
	send(129<<20, 0, "", nil, 413)
	send(4, 0, "", []byte("junk"), 400)
	send(5, 0, "", []byte("PK\x03\x04"), 400)
	send(4, 0, "expired", []byte("PK\x03\x04"), 410)
	part := make([]byte, zipPartSize)
	copy(part, "PK\x03\x04")
	total := zipPartSize + 1
	id := send(total, 0, "", part, 200)
	if _, _, err := s.uploads.take(id); err == nil {
		t.Fatal("incomplete upload accepted")
	}
	send(total, 0, id, part, 409)
	send(total, zipPartSize, id, []byte{42}, 200)
	file, n, err := s.uploads.take(id)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil || n != total || !bytes.Equal(data, append(part, 42)) {
		t.Fatal("upload changed")
	}
	if _, _, err := s.uploads.take(id); err == nil {
		t.Fatal("upload reused")
	}
	id = send(total, 0, "", part, 200)
	s.uploads.files[id].expires = time.Now().Add(-time.Minute)
	s.uploads.expire(id)
	if len(s.uploads.files) != 0 {
		t.Fatal("staged file not reclaimed")
	}
}
