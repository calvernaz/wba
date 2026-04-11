// Package resolver provides dual-mode key resolution for WBA verification.
//
// It unifies two key discovery modes:
//   - Local: fast O(1) lookup from the key store (hosted agents)
//   - Federated: fetch from remote Signature-Agent directory (self-hosted agents)
//
// Results are cached to avoid repeated remote fetches.
package resolver

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"sync"
	"time"

	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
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
	store  keystore.Store
	remote *directory.RemoteClient
	cache  *directoryCache
}

// NewDualResolver creates a resolver that checks local store, then remote.
func NewDualResolver(store keystore.Store) *DualResolver {
	return &DualResolver{
		store:  store,
		remote: directory.NewRemoteClient(),
		cache:  newDirectoryCache(15 * time.Minute),
	}
}

func (r *DualResolver) Resolve(ctx context.Context, kid string, signatureAgent string) (ed25519.PublicKey, *AgentIdentity, error) {
	// Fast path: local store lookup
	if r.store != nil {
		sk, err := r.store.LookupKeyByKID(ctx, kid)
		if err != nil {
			return nil, nil, fmt.Errorf("resolver: store lookup: %w", err)
		}
		if sk != nil {
			pub, err := extractEd25519PublicKey(sk.PublicKey)
			if err != nil {
				return nil, nil, fmt.Errorf("resolver: extract public key: %w", err)
			}
			// Look up agent domain for identity
			agent, _ := r.store.GetAgent(ctx, sk.TenantID, sk.AgentID)
			domain := ""
			if agent != nil {
				domain = agent.Domain
			}
			return pub, &AgentIdentity{
				AgentID: sk.AgentID,
				Domain:  domain,
				KID:     kid,
				Mode:    "local",
			}, nil
		}
	}

	// Federated path: fetch from Signature-Agent
	if signatureAgent == "" {
		return nil, nil, fmt.Errorf("resolver: key %q not found locally and no Signature-Agent provided", kid)
	}

	// Check cache
	if dir, ok := r.cache.get(signatureAgent); ok {
		jwk := directory.FindKeyInDirectory(dir, kid)
		if jwk == nil {
			return nil, nil, fmt.Errorf("resolver: key %q not found in cached directory for %s", kid, signatureAgent)
		}
		return r.jwkToKey(jwk, kid, signatureAgent)
	}

	// Fetch remote directory
	dir, err := r.remote.FetchDirectory(ctx, signatureAgent)
	if err != nil {
		return nil, nil, fmt.Errorf("resolver: fetch directory: %w", err)
	}

	r.cache.set(signatureAgent, dir)

	jwk := directory.FindKeyInDirectory(dir, kid)
	if jwk == nil {
		return nil, nil, fmt.Errorf("resolver: key %q not found in directory for %s", kid, signatureAgent)
	}

	return r.jwkToKey(jwk, kid, signatureAgent)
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

// directoryCache is a thread-safe TTL cache for directory responses.
type directoryCache struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	ttl     time.Duration
}

type cacheEntry struct {
	dir       *directory.DirectoryResponse
	expiresAt time.Time
}

func newDirectoryCache(ttl time.Duration) *directoryCache {
	return &directoryCache{
		entries: make(map[string]*cacheEntry),
		ttl:     ttl,
	}
}

func (c *directoryCache) get(domain string) (*directory.DirectoryResponse, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	e, ok := c.entries[domain]
	if !ok || time.Now().After(e.expiresAt) {
		return nil, false
	}
	return e.dir, true
}

func (c *directoryCache) set(domain string, dir *directory.DirectoryResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[domain] = &cacheEntry{
		dir:       dir,
		expiresAt: time.Now().Add(c.ttl),
	}
}
