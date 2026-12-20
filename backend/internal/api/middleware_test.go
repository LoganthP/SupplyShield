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
