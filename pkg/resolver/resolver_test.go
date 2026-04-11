package resolver

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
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

func TestDualResolver_MissingKey(t *testing.T) {
	store := keystore.NewMemoryStore()
	resolver := NewDualResolver(store)

	_, _, err := resolver.Resolve(context.Background(), "nonexistent-kid", "")
	if err == nil {
		t.Error("expected error for missing key without Signature-Agent")
	}
}

func TestDirectoryCache(t *testing.T) {
	cache := newDirectoryCache(100 * time.Millisecond)

	// Set entry
	cache.set("example.com", nil)

	// Get before expiry
	if _, ok := cache.get("example.com"); !ok {
		t.Error("expected cache hit before expiry")
	}

	// Wait for expiry
	time.Sleep(150 * time.Millisecond)

	// Get after expiry
	if _, ok := cache.get("example.com"); ok {
		t.Error("expected cache miss after expiry")
	}
}
