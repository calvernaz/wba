package ratelimit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
)

func TestKeyLimiter_AllowAndDeny(t *testing.T) {
	// 1 req/s, burst of 2
	kl := NewKeyLimiter(1, 2)

	// First 2 should be allowed (burst)
	if !kl.Allow("a") {
		t.Fatal("request 1 should be allowed")
	}
	if !kl.Allow("a") {
		t.Fatal("request 2 should be allowed (burst)")
	}
	// Third should be denied (burst exhausted, no time passed)
	if kl.Allow("a") {
		t.Fatal("request 3 should be denied")
	}

	// Different key should still be allowed
	if !kl.Allow("b") {
		t.Fatal("different key should be allowed")
	}
}

func TestKeyLimiter_Len(t *testing.T) {
	kl := NewKeyLimiter(10, 10)
	kl.Allow("a")
	kl.Allow("b")
	kl.Allow("c")
	if kl.Len() != 3 {
		t.Errorf("Len() = %d, want 3", kl.Len())
	}
}

func TestKeyLimiter_Cleanup(t *testing.T) {
	kl := NewKeyLimiter(10, 10, WithCleanupMaxAge(50*time.Millisecond))
	kl.Allow("stale")
	time.Sleep(100 * time.Millisecond)
	kl.Allow("fresh")

	removed := kl.Cleanup()
	if removed != 1 {
		t.Errorf("removed = %d, want 1", removed)
	}
	if kl.Len() != 1 {
		t.Errorf("Len() = %d, want 1 after cleanup", kl.Len())
	}
}

func TestMiddleware_Allows(t *testing.T) {
	kl := NewKeyLimiter(10, 10)
	handler := Middleware(kl, TenantOrIPKey)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", nil)
	ctx := authn.ContextWithIdentity(req.Context(), &authn.Identity{TenantID: "t1"})
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestMiddleware_Returns429(t *testing.T) {
	kl := NewKeyLimiter(1, 1) // 1 req/s, burst 1
	handler := Middleware(kl, TenantOrIPKey)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", nil)
	ctx := authn.ContextWithIdentity(req.Context(), &authn.Identity{TenantID: "t1"})
	req = req.WithContext(ctx)

	// First request passes
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", w.Code)
	}

	// Second request should be rejected
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req)
	if w2.Code != http.StatusTooManyRequests {
		t.Errorf("second request: status = %d, want 429", w2.Code)
	}
	if w2.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q, want \"1\"", w2.Header().Get("Retry-After"))
	}

	var body map[string]string
	json.Unmarshal(w2.Body.Bytes(), &body)
	if body["error"] != "rate limit exceeded" {
		t.Errorf("error = %q, want \"rate limit exceeded\"", body["error"])
	}
}

func TestTenantOrIPKey(t *testing.T) {
	tests := []struct {
		name     string
		tenantID string
		remote   string
		want     string
	}{
		{"tenant from context", "t1", "1.2.3.4:5678", "tenant:t1"},
		{"ip fallback", "", "1.2.3.4:5678", "ip:1.2.3.4"},
		{"ipv6", "", "[::1]:5678", "ip:[::1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.tenantID != "" {
				ctx := authn.ContextWithIdentity(req.Context(), &authn.Identity{TenantID: tt.tenantID})
				req = req.WithContext(ctx)
			}
			req.RemoteAddr = tt.remote
			got := TenantOrIPKey(req)
			if got != tt.want {
				t.Errorf("TenantOrIPKey() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFetchLimiter_PerDomain(t *testing.T) {
	fl := NewFetchLimiter(1, 2, 100, 100) // tight per-domain, generous global

	if !fl.Allow("example.com") {
		t.Fatal("request 1 should be allowed")
	}
	if !fl.Allow("example.com") {
		t.Fatal("request 2 should be allowed (burst)")
	}
	if fl.Allow("example.com") {
		t.Fatal("request 3 should be denied (per-domain)")
	}
	// Different domain should still work
	if !fl.Allow("other.com") {
		t.Fatal("different domain should be allowed")
	}
}

func TestFetchLimiter_GlobalCap(t *testing.T) {
	fl := NewFetchLimiter(100, 100, 1, 2) // generous per-domain, tight global

	if !fl.Allow("a.com") {
		t.Fatal("request 1 should be allowed")
	}
	if !fl.Allow("b.com") {
		t.Fatal("request 2 should be allowed")
	}
	// Global burst exhausted
	if fl.Allow("c.com") {
		t.Fatal("request 3 should be denied (global cap)")
	}
}

func TestFetchLimiter_Cleanup(t *testing.T) {
	fl := NewFetchLimiter(10, 10, 100, 100)
	fl.perDomain.maxAge = 50 * time.Millisecond

	fl.Allow("stale.com")
	time.Sleep(100 * time.Millisecond)
	fl.Allow("fresh.com")

	removed := fl.Cleanup()
	if removed != 1 {
		t.Errorf("removed = %d, want 1", removed)
	}
}
