package api

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-XSS-Protection", "0")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

type bucket struct {
	tokens float64
	last   time.Time
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
}

func NewRateLimiter(perMinute int) *RateLimiter {
	if perMinute <= 0 {
		perMinute = 180
	}
	return &RateLimiter{
		buckets: make(map[string]*bucket),
		rate:    float64(perMinute) / 60.0,
		burst:   float64(perMinute) / 2.0,
	}
}

func (rl *RateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[ip]
	if !ok {
		if len(rl.buckets) > 10000 {
			for k, v := range rl.buckets {
				if now.Sub(v.last) > 10*time.Minute {
					delete(rl.buckets, k)
				}
			}
		}
		rl.buckets[ip] = &bucket{tokens: rl.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * rl.rate
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Do not rate-limit health/readiness checks
		if r.URL.Path == "/api/health" || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		if !rl.Allow(ip) {
			writeError(w, http.StatusTooManyRequests, "Rate limit exceeded. Please wait briefly and try again.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
	})
}

// Single-operator access for private deployments. Terminate TLS at the proxy.
func OperatorAccess(next http.Handler) http.Handler {
	return OperatorAccessWithOrigins(nil)(next)
}

// OperatorAccessWithOrigins allows same-host requests plus explicitly configured
// frontend origins (required when Render Static Site calls Render Web Service).
func OperatorAccessWithOrigins(allowedOrigins []string) func(http.Handler) http.Handler {
	password := os.Getenv("SUPPLYSHIELD_PASSWORD")
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(o), "/"))
		if norm != "" {
			allowed[norm] = true
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
				if value := r.Header.Get("Origin"); value != "" {
					norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(value), "/"))
					origin, err := url.Parse(value)
					sameHost := err == nil && strings.EqualFold(origin.Host, r.Host)
					if !sameHost && !allowed[norm] {
						writeError(w, http.StatusForbidden, "Cross-origin changes are disabled.")
						return
					}
				}
			}
			if password != "" && r.Method != "OPTIONS" {
				user, pass, ok := r.BasicAuth()
				if !ok || user != "operator" || subtle.ConstantTimeCompare([]byte(pass), []byte(password)) != 1 {
					w.Header().Set("WWW-Authenticate", `Basic realm="SupplyShield", charset="UTF-8"`)
					writeError(w, http.StatusUnauthorized, "Operator sign-in required.")
					return
				}
			}
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	}
}
