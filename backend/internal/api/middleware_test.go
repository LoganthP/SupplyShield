package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAccess(t *testing.T) {
	t.Setenv("SUPPLYSHIELD_PASSWORD", "test-only")
	h := OperatorAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, c := range []struct {
		method, origin, pass string
		status               int
	}{{"GET", "", "", 401}, {"GET", "", "test-only", 204}, {"PATCH", "https://different.invalid", "test-only", 403}, {"POST", "https://example.com", "test-only", 204}} {
		r := httptest.NewRequest(c.method, "https://example.com/api/reports", nil)
		r.SetBasicAuth("operator", c.pass)
		r.Header.Set("Origin", c.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Fatal(w.Code, c.status)
		}
	}
}

func TestOperatorAccessWithAllowedOrigins(t *testing.T) {
	t.Setenv("SUPPLYSHIELD_PASSWORD", "")
	h := OperatorAccessWithOrigins([]string{"https://supplyshield-web.onrender.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	// Explicit Render frontend origin allowed on POST
	req := httptest.NewRequest(http.MethodPost, "https://supplyshield-api.onrender.com/api/scans", nil)
	req.Header.Set("Origin", "https://supplyshield-web.onrender.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for allowed cross-origin POST, got %d", w.Code)
	}

	// Unknown origin rejected with 403
	reqBad := httptest.NewRequest(http.MethodPost, "https://supplyshield-api.onrender.com/api/scans", nil)
	reqBad.Header.Set("Origin", "https://evil.invalid")
	wBad := httptest.NewRecorder()
	h.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown cross-origin POST, got %d", wBad.Code)
	}

	// Health probes bypass auth & origin checks
	for _, path := range []string{"/healthz", "/readyz"} {
		rh := httptest.NewRequest(http.MethodGet, "https://supplyshield-api.onrender.com"+path, nil)
		wh := httptest.NewRecorder()
		h.ServeHTTP(wh, rh)
		if wh.Code != http.StatusNoContent {
			t.Fatalf("expected %s to bypass OperatorAccess, got %d", path, wh.Code)
		}
	}
}
