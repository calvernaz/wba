// Package resolver provides dual-mode key resolution for WBA verification.
//
// It unifies two key discovery modes:
//   - Local: fast O(1) lookup from the key store (hosted agents)
//   - Federated: fetch from remote Signature-Agent directory (self-hosted agents)
//
// Results are cached to avoid repeated remote fetches.
package resolver

import (
	"container/list"
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
	"github.com/calvernaz/wba/pkg/ratelimit"
)

// AgentIdentity contains the verified identity of a signing agent.
type AgentIdentity struct {
	AgentID string // internal agent ID (local mode) or empty
	Domain  string // agent domain
	KID     string // key ID used
	Mode    string // "local" or "federated"
}

// KeyResolver resolves public keys for WBA signature verification.
type KeyResolver interface {
	Resolve(ctx context.Context, kid string, signatureAgent string) (ed25519.PublicKey, *AgentIdentity, error)
}

// extractEd25519PublicKey converts a JWK to an ed25519.PublicKey.
func extractEd25519PublicKey(jwk jwkutil.JWK) (ed25519.PublicKey, error) {
	pub, err := jwkutil.PublicKeyFromJWK(jwk)
	if err != nil {
		return nil, err
	}
	edKey, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("resolver: key is not Ed25519")
	}
	return edKey, nil
}

// DualResolver checks local store first, then falls back to remote directory.
type DualResolver struct {
	store                      keystore.Store
	remote                     *directory.RemoteClient
	cache                      *directoryCache
	log                        *slog.Logger
	inflight                   sync.Map // domain -> *inflightEntry
	fetchLimiter               *ratelimit.FetchLimiter
	strictDirectoryValidation  bool
}

// inflightEntry coordinates concurrent fetches for the same domain.
type inflightEntry struct {
	done   chan struct{}
	result *directory.FetchResult
	err    error
}

// ResolverOption configures a DualResolver.
type ResolverOption func(*DualResolver)

// WithCacheTTL sets the default TTL for directory cache entries.
func WithCacheTTL(ttl time.Duration) ResolverOption {
	return func(r *DualResolver) {
		r.cache.defaultTTL = ttl
	}
}

// WithMaxCacheEntries sets the maximum number of entries in the directory cache.
func WithMaxCacheEntries(n int) ResolverOption {
	return func(r *DualResolver) {
		r.cache.maxEntries = n
	}
}

// WithResolverLogger sets the logger for the resolver.
func WithResolverLogger(l *slog.Logger) ResolverOption {
	return func(r *DualResolver) {
		r.log = l
	}
}

// WithFetchLimiter sets a rate limiter for outbound directory fetches.
func WithFetchLimiter(fl *ratelimit.FetchLimiter) ResolverOption {
	return func(r *DualResolver) {
		r.fetchLimiter = fl
	}
}

// WithStrictDirectoryValidation requires remote directories to include valid
// self-signatures per §5.2. When true, directories without valid signatures
// are rejected. Default is false (lenient — SHOULD-level requirement).
func WithStrictDirectoryValidation(strict bool) ResolverOption {
	return func(r *DualResolver) {
		r.strictDirectoryValidation = strict
	}
}

// NewDualResolver creates a resolver that checks local store, then remote.
func NewDualResolver(store keystore.Store, opts ...ResolverOption) *DualResolver {
	r := &DualResolver{
		store:  store,
		remote: directory.NewRemoteClient(),
		cache:  newDirectoryCache(15*time.Minute, 1000),
		log:    slog.Default(),
	}
	for _, opt := range opts {
		opt(r)
	}
	r.log = r.log.With("component", "resolver")
	return r
}

// CacheStats returns current cache statistics.
func (r *DualResolver) CacheStats() CacheStats {
	return r.cache.stats()
}

func (r *DualResolver) Resolve(ctx context.Context, kid string, signatureAgent string) (ed25519.PublicKey, *AgentIdentity, error) {
	// Keystore lookup: check registered/synced keys
	if r.store != nil {
		sk, err := r.store.LookupKeyByKID(ctx, kid)
		if err != nil {
			return nil, nil, fmt.Errorf("resolver: store lookup: %w", err)
		}
		if sk != nil {
			agent, err := r.store.GetAgent(ctx, sk.TenantID, sk.AgentID)
			if err != nil {
				return nil, nil, fmt.Errorf("resolver: get agent: %w", err)
			}
			if agent.Status != keystore.StatusActive {
				return nil, nil, fmt.Errorf("resolver: agent %q is not active", sk.AgentID)
			}

			// Domain-binding: when Signature-Agent is present, verify the keystore
			// key's domain matches. A mismatch means this key belongs to a different
			// agent — skip it and fall through to federated resolution.
			if signatureAgent != "" && agent.Domain != signatureAgent {
				r.log.Warn("keystore domain mismatch, skipping local key",
					"kid", kid, "keystore_domain", agent.Domain,
					"signature_agent", signatureAgent, "agent_id", sk.AgentID)
			} else {
				pub, err := extractEd25519PublicKey(sk.PublicKey)
				if err != nil {
					return nil, nil, fmt.Errorf("resolver: extract public key: %w", err)
				}
				r.log.Debug("resolved key from keystore",
					"kid", kid, "agent_id", sk.AgentID, "domain", agent.Domain)
				return pub, &AgentIdentity{
					AgentID: sk.AgentID,
					Domain:  agent.Domain,
					KID:     kid,
					Mode:    "local",
				}, nil
			}
		}
	}

	// Federated path: fetch from Signature-Agent
	if signatureAgent == "" {
		return nil, nil, fmt.Errorf("resolver: key %q not found locally and no Signature-Agent provided", kid)
	}

	// Check cache
	if dir, ok := r.cache.get(signatureAgent); ok {
		r.log.Debug("cache hit", "domain", signatureAgent)
		jwk := directory.FindKeyInDirectory(dir, kid)
		if jwk == nil {
			return nil, nil, fmt.Errorf("resolver: key %q not found in cached directory for %s", kid, signatureAgent)
		}
		return r.jwkToKey(jwk, kid, signatureAgent)
	}

	// Fetch remote directory (with singleflight dedup)
	if r.fetchLimiter != nil && !r.fetchLimiter.Allow(signatureAgent) {
		r.log.Warn("fetch rate limited", "domain", signatureAgent)
		return nil, nil, fmt.Errorf("resolver: fetch rate limited for %s", signatureAgent)
	}
	r.log.Info("fetching remote directory", "domain", signatureAgent)
	result, err := r.fetchWithDedup(ctx, signatureAgent)
	if err != nil {
		return nil, nil, fmt.Errorf("resolver: fetch directory: %w", err)
	}

	ttl := clampTTL(result.MaxAge, r.cache.defaultTTL)

	// Validate directory self-signatures (§5.2)
	validated, err := directory.ValidateDirectorySignatures(result)
	if err != nil {
		r.log.Warn("directory signature validation error", "domain", signatureAgent, "err", err)
		if r.strictDirectoryValidation {
			return nil, nil, fmt.Errorf("resolver: directory signature validation failed for %s: %w", signatureAgent, err)
		}
		validated = result.Directory
	}
	if len(validated.Keys) == 0 && len(result.Directory.Keys) > 0 {
		r.log.Warn("all directory keys failed self-signature validation", "domain", signatureAgent)
		if r.strictDirectoryValidation {
			return nil, nil, fmt.Errorf("resolver: no keys passed self-signature validation for %s", signatureAgent)
		}
		validated = result.Directory
	}
	if len(validated.Keys) < len(result.Directory.Keys) {
		r.log.Info("directory signature validation filtered keys",
			"domain", signatureAgent,
			"total", len(result.Directory.Keys),
			"validated", len(validated.Keys))
	}

	r.cache.set(signatureAgent, validated, ttl)

	jwk := directory.FindKeyInDirectory(validated, kid)
	if jwk == nil {
		return nil, nil, fmt.Errorf("resolver: key %q not found in directory for %s", kid, signatureAgent)
	}

	return r.jwkToKey(jwk, kid, signatureAgent)
}

const (
	minCacheTTL = 30 * time.Second
	maxCacheTTL = 24 * time.Hour
)

// clampTTL returns the remote max-age clamped to [30s, 24h], or the default if 0.
func clampTTL(maxAge, defaultTTL time.Duration) time.Duration {
	if maxAge <= 0 {
		return defaultTTL
	}
	if maxAge < minCacheTTL {
		return minCacheTTL
	}
	if maxAge > maxCacheTTL {
		return maxCacheTTL
	}
	return maxAge
}

// fetchWithDedup ensures only one in-flight fetch per domain. Concurrent callers
// for the same domain share the result of the single fetch (singleflight pattern).
func (r *DualResolver) fetchWithDedup(ctx context.Context, domain string) (*directory.FetchResult, error) {
	// Fast path: join existing in-flight request
	if val, loaded := r.inflight.Load(domain); loaded {
		entry := val.(*inflightEntry)
		select {
		case <-entry.done:
			return entry.result, entry.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	// Slow path: try to be the one who fetches
	entry := &inflightEntry{done: make(chan struct{})}
	if actual, loaded := r.inflight.LoadOrStore(domain, entry); loaded {
		// Another goroutine beat us — wait on theirs
		entry = actual.(*inflightEntry)
		select {
		case <-entry.done:
			return entry.result, entry.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	// We own the fetch
	entry.result, entry.err = r.remote.FetchDirectoryWithMeta(ctx, domain)
	close(entry.done)
	r.inflight.Delete(domain)
	return entry.result, entry.err
}

func (r *DualResolver) jwkToKey(jwk *jwkutil.JWK, kid, domain string) (ed25519.PublicKey, *AgentIdentity, error) {
	// Validate time bounds
	now := time.Now().Unix()
	if jwk.NBF != 0 && now < jwk.NBF {
		return nil, nil, fmt.Errorf("resolver: key %q not yet valid", kid)
	}
	if jwk.EXP != 0 && now > jwk.EXP {
		return nil, nil, fmt.Errorf("resolver: key %q has expired", kid)
	}

	pub, err := extractEd25519PublicKey(*jwk)
	if err != nil {
		return nil, nil, fmt.Errorf("resolver: extract key: %w", err)
	}
	return pub, &AgentIdentity{
		Domain: domain,
		KID:    kid,
		Mode:   "federated",
	}, nil
}

// CacheStats holds directory cache statistics.
type CacheStats struct {
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Entries   int
}

// directoryCache is a thread-safe LRU cache with per-entry TTL for directory responses.
type directoryCache struct {
	mu         sync.Mutex
	entries    map[string]*list.Element
	order      *list.List // front = most recently used
	defaultTTL time.Duration
	maxEntries int

	hits      atomic.Uint64
	misses    atomic.Uint64
	evictions atomic.Uint64
}

type cacheEntry struct {
	key       string
	dir       *directory.DirectoryResponse
	expiresAt time.Time
}

func newDirectoryCache(defaultTTL time.Duration, maxEntries int) *directoryCache {
	return &directoryCache{
		entries:    make(map[string]*list.Element),
		order:      list.New(),
		defaultTTL: defaultTTL,
		maxEntries: maxEntries,
	}
}

func (c *directoryCache) get(domain string) (*directory.DirectoryResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[domain]
	if !ok {
		c.misses.Add(1)
		return nil, false
	}

	entry := elem.Value.(*cacheEntry)
	if time.Now().After(entry.expiresAt) {
		// Expired — remove and count as miss
		c.order.Remove(elem)
		delete(c.entries, domain)
		c.misses.Add(1)
		return nil, false
	}

	// Move to front (most recently used)
	c.order.MoveToFront(elem)
	c.hits.Add(1)
	return entry.dir, true
}

func (c *directoryCache) set(domain string, dir *directory.DirectoryResponse, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Update existing entry
	if elem, ok := c.entries[domain]; ok {
		c.order.MoveToFront(elem)
		entry := elem.Value.(*cacheEntry)
		entry.dir = dir
		entry.expiresAt = time.Now().Add(ttl)
		return
	}

	// Evict LRU if at capacity
	if c.order.Len() >= c.maxEntries {
		c.evictLRU()
	}

	entry := &cacheEntry{
		key:       domain,
		dir:       dir,
		expiresAt: time.Now().Add(ttl),
	}
	elem := c.order.PushFront(entry)
	c.entries[domain] = elem
}

// evictLRU removes the least-recently-used entry. Must be called with mu held.
func (c *directoryCache) evictLRU() {
	back := c.order.Back()
	if back == nil {
		return
	}
	entry := back.Value.(*cacheEntry)
	c.order.Remove(back)
	delete(c.entries, entry.key)
	c.evictions.Add(1)
}

func (c *directoryCache) stats() CacheStats {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()

	return CacheStats{
		Hits:      c.hits.Load(),
		Misses:    c.misses.Load(),
		Evictions: c.evictions.Load(),
		Entries:   n,
	}
}
