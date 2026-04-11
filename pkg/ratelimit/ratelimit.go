// Package ratelimit provides per-key token bucket rate limiting.
//
// It is used to protect:
//   - Registration API endpoints (keyed by tenant ID or IP)
//   - Federated directory fetches (keyed by domain)
package ratelimit

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
	"golang.org/x/time/rate"
)

// KeyLimiter maintains per-key token bucket rate limiters with automatic
// cleanup of stale entries.
type KeyLimiter struct {
	mu       sync.Mutex
	limiters map[string]*entry
	rate     rate.Limit
	burst    int
	maxAge   time.Duration
}

type entry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// Option configures a KeyLimiter.
type Option func(*KeyLimiter)

// WithCleanupMaxAge sets how long idle entries are kept before eviction.
// Default is 10 minutes.
func WithCleanupMaxAge(d time.Duration) Option {
	return func(kl *KeyLimiter) { kl.maxAge = d }
}

// NewKeyLimiter creates a per-key rate limiter.
// rps is requests per second, burst is the maximum burst size.
func NewKeyLimiter(rps float64, burst int, opts ...Option) *KeyLimiter {
	kl := &KeyLimiter{
		limiters: make(map[string]*entry),
		rate:     rate.Limit(rps),
		burst:    burst,
		maxAge:   10 * time.Minute,
	}
	for _, o := range opts {
		o(kl)
	}
	return kl
}

// Allow reports whether a request for the given key is allowed.
func (kl *KeyLimiter) Allow(key string) bool {
	kl.mu.Lock()
	e, ok := kl.limiters[key]
	if !ok {
		e = &entry{limiter: rate.NewLimiter(kl.rate, kl.burst)}
		kl.limiters[key] = e
	}
	e.lastSeen = time.Now()
	kl.mu.Unlock()
	return e.limiter.Allow()
}

// Len returns the number of tracked keys.
func (kl *KeyLimiter) Len() int {
	kl.mu.Lock()
	defer kl.mu.Unlock()
	return len(kl.limiters)
}

// Cleanup removes entries that haven't been seen within maxAge.
func (kl *KeyLimiter) Cleanup() int {
	kl.mu.Lock()
	defer kl.mu.Unlock()
	cutoff := time.Now().Add(-kl.maxAge)
	removed := 0
	for k, e := range kl.limiters {
		if e.lastSeen.Before(cutoff) {
			delete(kl.limiters, k)
			removed++
		}
	}
	return removed
}

// StartCleanup runs periodic cleanup in a background goroutine.
// Call the returned function to stop it.
func (kl *KeyLimiter) StartCleanup(interval time.Duration) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				kl.Cleanup()
			case <-done:
				return
			}
		}
	}()
	return func() { close(done) }
}

// Middleware returns HTTP middleware that rate-limits requests using keyFunc
// to extract the rate-limit key from each request.
func Middleware(limiter *KeyLimiter, keyFunc func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFunc(r)
			if !limiter.Allow(key) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// TenantOrIPKey extracts the tenant ID from the authenticated identity
// in the request context, falling back to the client IP address.
func TenantOrIPKey(r *http.Request) string {
	if id := authn.IdentityFromContext(r.Context()); id != nil {
		return "tenant:" + id.TenantID
	}
	// Strip port from RemoteAddr
	ip := r.RemoteAddr
	if idx := strings.LastIndex(ip, ":"); idx != -1 {
		// Handle IPv6 [::1]:port
		if bracketIdx := strings.LastIndex(ip, "]"); bracketIdx != -1 && bracketIdx < idx {
			ip = ip[:idx]
		} else if !strings.Contains(ip, "[") {
			ip = ip[:idx]
		}
	}
	return "ip:" + ip
}

// FetchLimiter combines per-domain and global rate limiting for outbound
// directory fetches.
type FetchLimiter struct {
	perDomain *KeyLimiter
	global    *rate.Limiter
}

// NewFetchLimiter creates a fetch rate limiter.
// domainRPS/domainBurst control per-domain limits.
// globalRPS/globalBurst control the aggregate limit across all domains.
func NewFetchLimiter(domainRPS float64, domainBurst int, globalRPS float64, globalBurst int) *FetchLimiter {
	return &FetchLimiter{
		perDomain: NewKeyLimiter(domainRPS, domainBurst),
		global:    rate.NewLimiter(rate.Limit(globalRPS), globalBurst),
	}
}

// Allow reports whether a fetch to the given domain is allowed.
// It checks both the per-domain and global limits.
func (fl *FetchLimiter) Allow(domain string) bool {
	if !fl.global.Allow() {
		return false
	}
	return fl.perDomain.Allow(domain)
}

// Cleanup removes stale per-domain entries.
func (fl *FetchLimiter) Cleanup() int {
	return fl.perDomain.Cleanup()
}

// RetryAfterSeconds returns the Retry-After value as a string.
func RetryAfterSeconds(seconds int) string {
	return strconv.Itoa(seconds)
}
