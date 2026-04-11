package resolver

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
	"github.com/calvernaz/wba/pkg/ratelimit"
)

func TestDualResolver_LocalLookup(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	store.CreateAgent(ctx, keystore.Agent{
		ID:       "agent-1",
		TenantID: "tenant-1",
		Domain:   "acme-bot.com",
	})

	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)

	store.StoreKey(ctx, keystore.StoredKey{
		KID:       kid,
		AgentID:   "agent-1",
		TenantID:  "tenant-1",
		PublicKey:  pub,
		NotBefore: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	})

	resolver := NewDualResolver(store)

	key, identity, err := resolver.Resolve(ctx, kid, "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if identity.Mode != "local" {
		t.Errorf("Mode = %q, want %q", identity.Mode, "local")
	}
	if identity.Domain != "acme-bot.com" {
		t.Errorf("Domain = %q, want %q", identity.Domain, "acme-bot.com")
	}
	if identity.AgentID != "agent-1" {
		t.Errorf("AgentID = %q, want %q", identity.AgentID, "agent-1")
	}
	if len(key) != ed25519.PublicKeySize {
		t.Errorf("key size = %d, want %d", len(key), ed25519.PublicKeySize)
	}
}

func TestDualResolver_LocalLookupRejectsSuspendedAgent(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	if err := store.CreateAgent(ctx, keystore.Agent{
		ID:       "agent-1",
		TenantID: "tenant-1",
		Domain:   "acme-bot.com",
		Status:   keystore.StatusSuspended,
	}); err != nil {
		t.Fatal(err)
	}

	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)

	if err := store.StoreKey(ctx, keystore.StoredKey{
		KID:       kid,
		AgentID:   "agent-1",
		TenantID:  "tenant-1",
		PublicKey: pub,
		NotBefore: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	resolver := NewDualResolver(store)

	_, _, err = resolver.Resolve(ctx, kid, "")
	if err == nil {
		t.Fatal("expected suspended agent lookup to be rejected")
	}
}

func TestDualResolver_MissingKey(t *testing.T) {
	store := keystore.NewMemoryStore()
	resolver := NewDualResolver(store)

	_, _, err := resolver.Resolve(context.Background(), "nonexistent-kid", "")
	if err == nil {
		t.Error("expected error for missing key without Signature-Agent")
	}
}

func TestDirectoryCache_BasicTTL(t *testing.T) {
	cache := newDirectoryCache(100*time.Millisecond, 1000)

	cache.set("example.com", nil, 100*time.Millisecond)

	if _, ok := cache.get("example.com"); !ok {
		t.Error("expected cache hit before expiry")
	}

	time.Sleep(150 * time.Millisecond)

	if _, ok := cache.get("example.com"); ok {
		t.Error("expected cache miss after expiry")
	}
}

func TestDirectoryCache_CustomTTL(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 1000)

	// Set with a short per-entry TTL (simulating Cache-Control max-age)
	cache.set("short.com", &directory.DirectoryResponse{}, 50*time.Millisecond)
	// Set with default-like TTL
	cache.set("long.com", &directory.DirectoryResponse{}, time.Hour)

	// Both should be present
	if _, ok := cache.get("short.com"); !ok {
		t.Error("expected cache hit for short.com")
	}
	if _, ok := cache.get("long.com"); !ok {
		t.Error("expected cache hit for long.com")
	}

	time.Sleep(80 * time.Millisecond)

	// short.com should be expired
	if _, ok := cache.get("short.com"); ok {
		t.Error("expected cache miss for short.com after per-entry TTL")
	}
	// long.com should still be present
	if _, ok := cache.get("long.com"); !ok {
		t.Error("expected cache hit for long.com (long TTL)")
	}
}

func TestDirectoryCache_LRUEviction(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 3)

	cache.set("a.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("b.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("c.com", &directory.DirectoryResponse{}, time.Hour)

	// Access a.com to make it recently used
	cache.get("a.com")

	// Insert d.com — should evict b.com (least recently used)
	cache.set("d.com", &directory.DirectoryResponse{}, time.Hour)

	if _, ok := cache.get("b.com"); ok {
		t.Error("expected b.com to be evicted (LRU)")
	}
	if _, ok := cache.get("a.com"); !ok {
		t.Error("expected a.com to still be cached (recently used)")
	}
	if _, ok := cache.get("c.com"); !ok {
		t.Error("expected c.com to still be cached")
	}
	if _, ok := cache.get("d.com"); !ok {
		t.Error("expected d.com to be cached")
	}

	stats := cache.stats()
	if stats.Evictions != 1 {
		t.Errorf("Evictions = %d, want 1", stats.Evictions)
	}
}

func TestDirectoryCache_Stats(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 1000)

	cache.set("a.com", &directory.DirectoryResponse{}, time.Hour)

	// Hit
	cache.get("a.com")
	// Miss
	cache.get("unknown.com")
	// Another hit
	cache.get("a.com")

	stats := cache.stats()
	if stats.Hits != 2 {
		t.Errorf("Hits = %d, want 2", stats.Hits)
	}
	if stats.Misses != 1 {
		t.Errorf("Misses = %d, want 1", stats.Misses)
	}
	if stats.Entries != 1 {
		t.Errorf("Entries = %d, want 1", stats.Entries)
	}
}

func TestDirectoryCache_EvictionCountsMultiple(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 2)

	cache.set("a.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("b.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("c.com", &directory.DirectoryResponse{}, time.Hour) // evicts a
	cache.set("d.com", &directory.DirectoryResponse{}, time.Hour) // evicts b

	stats := cache.stats()
	if stats.Evictions != 2 {
		t.Errorf("Evictions = %d, want 2", stats.Evictions)
	}
	if stats.Entries != 2 {
		t.Errorf("Entries = %d, want 2", stats.Entries)
	}
}

func TestDualResolver_WithOptions(t *testing.T) {
	store := keystore.NewMemoryStore()
	r := NewDualResolver(store,
		WithCacheTTL(5*time.Minute),
		WithMaxCacheEntries(50),
	)

	if r.cache.defaultTTL != 5*time.Minute {
		t.Errorf("defaultTTL = %v, want 5m", r.cache.defaultTTL)
	}
	if r.cache.maxEntries != 50 {
		t.Errorf("maxEntries = %d, want 50", r.cache.maxEntries)
	}
}

func TestDualResolver_CacheStats(t *testing.T) {
	store := keystore.NewMemoryStore()
	r := NewDualResolver(store)

	// Populate cache directly for testing
	r.cache.set("test.com", &directory.DirectoryResponse{
		Keys: []jwkutil.JWK{{KID: "k1", KTY: "OKP"}},
	}, time.Hour)

	r.cache.get("test.com")
	r.cache.get("miss.com")

	stats := r.CacheStats()
	if stats.Hits != 1 {
		t.Errorf("Hits = %d, want 1", stats.Hits)
	}
	if stats.Misses != 1 {
		t.Errorf("Misses = %d, want 1", stats.Misses)
	}
}

func TestDirectoryCache_UpdateExisting(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 3)

	dir1 := &directory.DirectoryResponse{Keys: []jwkutil.JWK{{KID: "old"}}}
	dir2 := &directory.DirectoryResponse{Keys: []jwkutil.JWK{{KID: "new"}}}

	cache.set("a.com", dir1, time.Hour)
	cache.set("b.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("c.com", &directory.DirectoryResponse{}, time.Hour)

	// Update a.com — should not evict anything
	cache.set("a.com", dir2, time.Hour)

	stats := cache.stats()
	if stats.Evictions != 0 {
		t.Errorf("Evictions = %d, want 0 (update should not evict)", stats.Evictions)
	}
	if stats.Entries != 3 {
		t.Errorf("Entries = %d, want 3", stats.Entries)
	}

	got, ok := cache.get("a.com")
	if !ok {
		t.Fatal("expected cache hit for a.com")
	}
	if got.Keys[0].KID != "new" {
		t.Errorf("KID = %q, want %q", got.Keys[0].KID, "new")
	}
}

func TestDirectoryCache_ExpiredEntryIsMiss(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 1000)

	cache.set("a.com", &directory.DirectoryResponse{}, 10*time.Millisecond)
	time.Sleep(20 * time.Millisecond)

	_, ok := cache.get("a.com")
	if ok {
		t.Error("expected miss for expired entry")
	}

	stats := cache.stats()
	if stats.Misses != 1 {
		t.Errorf("Misses = %d, want 1 (expired entry should be a miss)", stats.Misses)
	}
	// Expired entry should be removed
	if stats.Entries != 0 {
		t.Errorf("Entries = %d, want 0 (expired entry should be removed)", stats.Entries)
	}
}

func TestDirectoryCache_LRUEvictionOrder(t *testing.T) {
	// Verify exact LRU order with access pattern
	cache := newDirectoryCache(time.Hour, 3)

	cache.set("a.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("b.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("c.com", &directory.DirectoryResponse{}, time.Hour)

	// Access order: c (set last), then a, then b
	cache.get("a.com") // order: a, c, b
	cache.get("b.com") // order: b, a, c

	// Insert d — should evict c (LRU)
	cache.set("d.com", &directory.DirectoryResponse{}, time.Hour)

	if _, ok := cache.get("c.com"); ok {
		t.Error("expected c.com to be evicted")
	}

	// a, b, d should remain
	for _, domain := range []string{"a.com", "b.com", "d.com"} {
		if _, ok := cache.get(domain); !ok {
			t.Errorf("expected %s to still be cached", domain)
		}
	}
}

func TestDirectoryCache_MaxEntriesOne(t *testing.T) {
	cache := newDirectoryCache(time.Hour, 1)

	cache.set("a.com", &directory.DirectoryResponse{}, time.Hour)
	cache.set("b.com", &directory.DirectoryResponse{}, time.Hour)

	if _, ok := cache.get("a.com"); ok {
		t.Error("expected a.com evicted with maxEntries=1")
	}
	if _, ok := cache.get("b.com"); !ok {
		t.Error("expected b.com present")
	}

	stats := cache.stats()
	if stats.Evictions != 1 {
		t.Errorf("Evictions = %d, want 1", stats.Evictions)
	}
}

func TestDirectoryCache_ManyEntries(t *testing.T) {
	max := 100
	cache := newDirectoryCache(time.Hour, max)

	for i := 0; i < 200; i++ {
		domain := fmt.Sprintf("agent-%d.com", i)
		cache.set(domain, &directory.DirectoryResponse{}, time.Hour)
	}

	stats := cache.stats()
	if stats.Entries != max {
		t.Errorf("Entries = %d, want %d", stats.Entries, max)
	}
	if stats.Evictions != 100 {
		t.Errorf("Evictions = %d, want 100", stats.Evictions)
	}
}

func TestClampTTL(t *testing.T) {
	defaultTTL := 15 * time.Minute

	tests := []struct {
		name     string
		maxAge   time.Duration
		want     time.Duration
	}{
		{"zero falls back to default", 0, defaultTTL},
		{"negative falls back to default", -5 * time.Second, defaultTTL},
		{"below minimum clamps to 30s", 10 * time.Second, 30 * time.Second},
		{"at minimum", 30 * time.Second, 30 * time.Second},
		{"normal value passes through", 10 * time.Minute, 10 * time.Minute},
		{"at maximum", 24 * time.Hour, 24 * time.Hour},
		{"above maximum clamps to 24h", 48 * time.Hour, 24 * time.Hour},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clampTTL(tt.maxAge, defaultTTL)
			if got != tt.want {
				t.Errorf("clampTTL(%v, %v) = %v, want %v", tt.maxAge, defaultTTL, got, tt.want)
			}
		})
	}
}

func TestSingleflightDedup(t *testing.T) {
	store := keystore.NewMemoryStore()
	r := NewDualResolver(store)

	// Count how many actual HTTP fetches happen
	var fetchCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fetchCount.Add(1)
		// Simulate slow response to allow concurrent requests to pile up
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", directory.ContentType)
		w.Header().Set("Cache-Control", "max-age=300")
		json.NewEncoder(w).Encode(directory.DirectoryResponse{
			Keys: []jwkutil.JWK{{KID: "test-kid", KTY: "OKP"}},
		})
	}))
	defer srv.Close()

	// Point the remote client at our test server
	r.remote = &directory.RemoteClient{}
	r.remote.SetHTTPClient(srv.Client())
	r.remote.SetBaseURLForTest(srv.URL)

	// Launch multiple concurrent fetches for the same domain
	const concurrency = 10
	var wg sync.WaitGroup
	errs := make([]error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = r.fetchWithDedup(context.Background(), "test-domain")
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d got error: %v", i, err)
		}
	}

	// Only one actual fetch should have occurred
	count := fetchCount.Load()
	if count != 1 {
		t.Errorf("fetchCount = %d, want 1 (singleflight should dedup)", count)
	}
}

func TestDualResolver_FetchRateLimited(t *testing.T) {
	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		json.NewEncoder(w).Encode(directory.DirectoryResponse{Keys: []jwkutil.JWK{pub}})
	}))
	defer srv.Close()

	store := keystore.NewMemoryStore()
	fl := ratelimit.NewFetchLimiter(1, 1, 100, 100)
	r := NewDualResolver(store, WithFetchLimiter(fl))
	r.remote.SetBaseURLForTest(srv.URL)

	ctx := context.Background()

	// First fetch succeeds
	_, _, err = r.Resolve(ctx, kid, "test.example.com")
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}

	// Evict from cache to force another fetch
	r.cache = newDirectoryCache(15*time.Minute, 1000)

	// Second fetch should be rate limited
	_, _, err = r.Resolve(ctx, kid, "test.example.com")
	if err == nil {
		t.Fatal("expected rate limit error, got nil")
	}
	if !contains(err.Error(), "rate limited") {
		t.Errorf("error = %q, want to contain 'rate limited'", err.Error())
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// --- Domain-binding security tests ---

// Test: Signature-Agent present + keystore domain matches → resolve from keystore (local)
func TestDualResolver_DomainBindMatch(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	store.CreateAgent(ctx, keystore.Agent{
		ID: "agent-1", TenantID: "tenant-1", Domain: "acme-bot.com",
	})

	pub, _, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)

	store.StoreKey(ctx, keystore.StoredKey{
		KID: kid, AgentID: "agent-1", TenantID: "tenant-1",
		PublicKey: pub, NotBefore: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour),
	})

	r := NewDualResolver(store)

	// Signature-Agent matches the keystore agent's domain → should resolve locally
	key, identity, err := r.Resolve(ctx, kid, "acme-bot.com")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if identity.Mode != "local" {
		t.Errorf("Mode = %q, want %q", identity.Mode, "local")
	}
	if identity.Domain != "acme-bot.com" {
		t.Errorf("Domain = %q, want %q", identity.Domain, "acme-bot.com")
	}
	if len(key) != ed25519.PublicKeySize {
		t.Errorf("key size = %d, want %d", len(key), ed25519.PublicKeySize)
	}
}

// Test: Signature-Agent present + keystore domain mismatch → skip keystore, fall to federated
func TestDualResolver_DomainBindMismatchFallsToFederated(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	// Register agent under domain "evil.com"
	store.CreateAgent(ctx, keystore.Agent{
		ID: "evil-agent", TenantID: "tenant-evil", Domain: "evil.com",
	})

	pub, _, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)

	store.StoreKey(ctx, keystore.StoredKey{
		KID: kid, AgentID: "evil-agent", TenantID: "tenant-evil",
		PublicKey: pub, NotBefore: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour),
	})

	// Set up a remote directory for the legitimate domain
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		json.NewEncoder(w).Encode(directory.DirectoryResponse{Keys: []jwkutil.JWK{pub}})
	}))
	defer srv.Close()

	r := NewDualResolver(store)
	r.remote.SetBaseURLForTest(srv.URL)

	// Signature-Agent is "legitimate-bot.com" but keystore key belongs to "evil.com"
	// Should skip keystore and fall through to federated
	key, identity, err := r.Resolve(ctx, kid, "legitimate-bot.com")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if identity.Mode != "federated" {
		t.Errorf("Mode = %q, want %q (should skip mismatched keystore key)", identity.Mode, "federated")
	}
	if identity.Domain != "legitimate-bot.com" {
		t.Errorf("Domain = %q, want %q", identity.Domain, "legitimate-bot.com")
	}
	if len(key) != ed25519.PublicKeySize {
		t.Errorf("key size = %d, want %d", len(key), ed25519.PublicKeySize)
	}
}

// Test: Signature-Agent mismatch + no remote directory → error
func TestDualResolver_DomainBindMismatchNoRemote(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	store.CreateAgent(ctx, keystore.Agent{
		ID: "agent-1", TenantID: "tenant-1", Domain: "other.com",
	})

	pub, _, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)

	store.StoreKey(ctx, keystore.StoredKey{
		KID: kid, AgentID: "agent-1", TenantID: "tenant-1",
		PublicKey: pub, NotBefore: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour),
	})

	// No remote server → federated fetch will fail
	r := NewDualResolver(store)
	r.remote.SetBaseURLForTest("http://127.0.0.1:1") // unreachable

	_, _, err := r.Resolve(ctx, kid, "legitimate-bot.com")
	if err == nil {
		t.Fatal("expected error when domain mismatches and remote is unreachable")
	}
}

// Test: No Signature-Agent → keystore lookup works as before (no domain check)
func TestDualResolver_NoSignatureAgentUsesKeystore(t *testing.T) {
	ctx := context.Background()
	store := keystore.NewMemoryStore()

	store.CreateAgent(ctx, keystore.Agent{
		ID: "agent-1", TenantID: "tenant-1", Domain: "acme-bot.com",
	})

	pub, _, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)

	store.StoreKey(ctx, keystore.StoredKey{
		KID: kid, AgentID: "agent-1", TenantID: "tenant-1",
		PublicKey: pub, NotBefore: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour),
	})

	r := NewDualResolver(store)

	// Empty Signature-Agent → should still resolve from keystore
	key, identity, err := r.Resolve(ctx, kid, "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if identity.Mode != "local" {
		t.Errorf("Mode = %q, want %q", identity.Mode, "local")
	}
	if len(key) != ed25519.PublicKeySize {
		t.Errorf("key size = %d, want %d", len(key), ed25519.PublicKeySize)
	}
}
