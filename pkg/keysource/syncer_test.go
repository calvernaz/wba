package keysource

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// mockSource is a configurable mock KeySource for testing.
type mockSource struct {
	name    string
	keys    []KeyEntry
	err     error
	calls   int
	mu      sync.Mutex
}

func (m *mockSource) Name() string { return m.name }

func (m *mockSource) FetchKeys(_ context.Context) ([]KeyEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return nil, m.err
	}
	cp := make([]KeyEntry, len(m.keys))
	copy(cp, m.keys)
	return cp, nil
}

func (m *mockSource) setCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func generateTestEntry(tenantID, agentID, domain string) (KeyEntry, jwkutil.JWK) {
	pub, _, _ := jwkutil.GenerateEd25519()
	return KeyEntry{
		AgentID:   agentID,
		Domain:    domain,
		TenantID:  tenantID,
		AgentName: agentID + "-bot",
		PublicKey: pub,
		NotBefore: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}, pub
}

func TestSanitizeKey_Valid(t *testing.T) {
	pub, _, _ := jwkutil.GenerateEd25519()
	sanitized, kid, err := SanitizeKey(pub)
	if err != nil {
		t.Fatalf("SanitizeKey: %v", err)
	}
	if kid == "" {
		t.Error("expected non-empty KID")
	}
	if sanitized.D != "" {
		t.Error("private key material should be stripped")
	}
	if sanitized.KID != kid {
		t.Errorf("KID not set on sanitized key: got %q want %q", sanitized.KID, kid)
	}
	if sanitized.Use != "sig" {
		t.Errorf("Use not set to sig: %q", sanitized.Use)
	}
}

func TestSanitizeKey_StripsPrivateKey(t *testing.T) {
	_, priv, _ := jwkutil.GenerateEd25519()
	if priv.D == "" {
		t.Fatal("test setup: private key should have D")
	}
	sanitized, _, err := SanitizeKey(priv)
	if err != nil {
		t.Fatalf("SanitizeKey: %v", err)
	}
	if sanitized.D != "" {
		t.Error("D should be stripped from sanitized key")
	}
}

func TestSanitizeKey_RejectsUnsupportedKeyType(t *testing.T) {
	key := jwkutil.JWK{KTY: "RSA"}
	_, _, err := SanitizeKey(key)
	if err == nil {
		t.Error("expected error for unsupported key type")
	}
}

func TestSanitizeKey_RejectsInvalidOKP(t *testing.T) {
	key := jwkutil.JWK{KTY: "OKP", CRV: "X25519", X: "abc"}
	_, _, err := SanitizeKey(key)
	if err == nil {
		t.Error("expected error for unsupported OKP curve")
	}

	key2 := jwkutil.JWK{KTY: "OKP", CRV: "Ed25519"}
	_, _, err = SanitizeKey(key2)
	if err == nil {
		t.Error("expected error for missing X")
	}
}

func TestSyncer_BasicSync(t *testing.T) {
	store := keystore.NewMemoryStore()
	entry, _ := generateTestEntry("tenant-1", "bot-1", "bot1.example.com")

	src := &mockSource{name: "test-src", keys: []KeyEntry{entry}}

	syncer := NewSyncer(store, WithGracePeriod(3), WithSyncLogger(slog.Default()))
	syncer.AddSource(src)

	ctx := context.Background()
	if err := syncer.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	// Agent should be created
	agents, err := store.ListAgents(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 1 {
		t.Fatalf("expected 1 agent, got %d", len(agents))
	}
	if agents[0].Domain != "bot1.example.com" {
		t.Errorf("agent domain = %q, want bot1.example.com", agents[0].Domain)
	}

	// Key should be stored
	agentID := "test-src:tenant-1:bot-1"
	keys, err := store.GetActiveKeys(ctx, agentID)
	if err != nil {
		t.Fatalf("GetActiveKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}

	// Generation should be 1
	if g := syncer.Generation("test-src"); g != 1 {
		t.Errorf("generation = %d, want 1", g)
	}
}

func TestSyncer_IdempotentSync(t *testing.T) {
	store := keystore.NewMemoryStore()
	entry, _ := generateTestEntry("t1", "bot1", "bot1.com")
	src := &mockSource{name: "src", keys: []KeyEntry{entry}}

	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src)

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := syncer.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce #%d: %v", i, err)
		}
	}

	// Should still have exactly 1 agent and 1 key
	agents, _ := store.ListAgents(ctx, "t1")
	if len(agents) != 1 {
		t.Errorf("expected 1 agent after 5 syncs, got %d", len(agents))
	}

	keys, _ := store.GetActiveKeys(ctx, "src:t1:bot1")
	if len(keys) != 1 {
		t.Errorf("expected 1 key after 5 syncs, got %d", len(keys))
	}
}

func TestSyncer_KeyRotation(t *testing.T) {
	store := keystore.NewMemoryStore()
	entry1, pub1 := generateTestEntry("t1", "bot1", "bot1.com")
	kid1, _ := jwkutil.Thumbprint(pub1)

	src := &mockSource{name: "src", keys: []KeyEntry{entry1}}
	syncer := NewSyncer(store, WithGracePeriod(2))
	syncer.AddSource(src)

	ctx := context.Background()
	syncer.SyncOnce(ctx)

	// Replace key with a new one
	entry2, pub2 := generateTestEntry("t1", "bot1", "bot1.com")
	kid2, _ := jwkutil.Thumbprint(pub2)
	src.mu.Lock()
	src.keys = []KeyEntry{entry2}
	src.mu.Unlock()

	// Sync twice more — first miss + one more (need 2 consecutive to revoke with grace=2)
	syncer.SyncOnce(ctx)
	syncer.SyncOnce(ctx)

	// Old key should NOT be revoked yet (only 2 misses, grace=2 means we need gen-firstMiss >= 2)
	k1, _ := store.LookupKeyByKID(ctx, kid1)
	if k1 == nil {
		// Actually, let's check: gen starts at 1, first miss at gen 2, now at gen 3.
		// gen(3) - firstMiss(2) = 1, which is < grace(2), so not revoked yet.
		t.Error("old key revoked too early")
	}

	// Third sync — now gen(4) - firstMiss(2) = 2 >= grace(2), so revoked
	syncer.SyncOnce(ctx)
	k1after, _ := store.LookupKeyByKID(ctx, kid1)
	if k1after != nil {
		t.Error("old key should be revoked after grace period")
	}

	// New key should still be active
	k2, _ := store.LookupKeyByKID(ctx, kid2)
	if k2 == nil {
		t.Error("new key should be active")
	}
}

func TestSyncer_GracePeriod_NoRevokeOnTransientFailure(t *testing.T) {
	store := keystore.NewMemoryStore()
	entry, _ := generateTestEntry("t1", "bot1", "bot1.com")

	src := &mockSource{name: "src", keys: []KeyEntry{entry}}
	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src)

	ctx := context.Background()
	syncer.SyncOnce(ctx) // gen 1: key present

	// Source fails — should NOT advance generation, so no revocations
	src.mu.Lock()
	src.err = fmt.Errorf("aws: connection timeout")
	src.mu.Unlock()

	syncer.SyncOnce(ctx)

	// Generation should still be 1 (not advanced on failure)
	if g := syncer.Generation("src"); g != 1 {
		t.Errorf("generation after failure = %d, want 1 (unchanged)", g)
	}
}

func TestSyncer_MultiTenant(t *testing.T) {
	store := keystore.NewMemoryStore()
	e1, _ := generateTestEntry("tenant-a", "bot1", "bot1.a.com")
	e2, _ := generateTestEntry("tenant-b", "bot1", "bot1.b.com")

	src := &mockSource{name: "src", keys: []KeyEntry{e1, e2}}
	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src)

	ctx := context.Background()
	syncer.SyncOnce(ctx)

	agentsA, _ := store.ListAgents(ctx, "tenant-a")
	agentsB, _ := store.ListAgents(ctx, "tenant-b")

	if len(agentsA) != 1 {
		t.Errorf("tenant-a: expected 1 agent, got %d", len(agentsA))
	}
	if len(agentsB) != 1 {
		t.Errorf("tenant-b: expected 1 agent, got %d", len(agentsB))
	}

	// Same agent-id "bot1" should produce different internal IDs
	if agentsA[0].ID == agentsB[0].ID {
		t.Error("agents from different tenants should have different internal IDs")
	}
}

func TestSyncer_InvalidKeysSkipped(t *testing.T) {
	store := keystore.NewMemoryStore()
	good, _ := generateTestEntry("t1", "bot1", "bot1.com")
	bad := KeyEntry{
		AgentID:  "bot2",
		TenantID: "t1",
		PublicKey: jwkutil.JWK{KTY: "RSA"}, // unsupported
	}

	src := &mockSource{name: "src", keys: []KeyEntry{good, bad}}
	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src)

	ctx := context.Background()
	if err := syncer.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	// Only the valid key should be stored
	keys, _ := store.GetActiveKeys(ctx, "src:t1:bot1")
	if len(keys) != 1 {
		t.Errorf("expected 1 valid key, got %d", len(keys))
	}
}

func TestSyncer_MultipleSources(t *testing.T) {
	store := keystore.NewMemoryStore()
	e1, _ := generateTestEntry("t1", "bot1", "bot1.com")
	e2, _ := generateTestEntry("t1", "bot2", "bot2.com")

	src1 := &mockSource{name: "src-a", keys: []KeyEntry{e1}}
	src2 := &mockSource{name: "src-b", keys: []KeyEntry{e2}}

	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src1)
	syncer.AddSource(src2)

	ctx := context.Background()
	syncer.SyncOnce(ctx)

	// Both agents should exist with source-qualified IDs
	agents, _ := store.ListAgents(ctx, "t1")
	if len(agents) != 2 {
		t.Errorf("expected 2 agents from 2 sources, got %d", len(agents))
	}
}

func TestSyncer_KeyReappearsResetsGrace(t *testing.T) {
	store := keystore.NewMemoryStore()
	entry, pub := generateTestEntry("t1", "bot1", "bot1.com")
	kid, _ := jwkutil.Thumbprint(pub)

	src := &mockSource{name: "src", keys: []KeyEntry{entry}}
	syncer := NewSyncer(store, WithGracePeriod(3))
	syncer.AddSource(src)

	ctx := context.Background()
	syncer.SyncOnce(ctx) // gen 1: present

	// Remove key for 2 generations
	src.mu.Lock()
	src.keys = nil
	src.mu.Unlock()
	syncer.SyncOnce(ctx) // gen 2: miss (firstMiss=2)
	syncer.SyncOnce(ctx) // gen 3: miss (firstMiss=2, 3-2=1 < 3)

	// Key reappears
	src.mu.Lock()
	src.keys = []KeyEntry{entry}
	src.mu.Unlock()
	syncer.SyncOnce(ctx) // gen 4: present again, resets firstMiss

	// Remove again for 2 more generations — should NOT revoke (grace counter reset)
	src.mu.Lock()
	src.keys = nil
	src.mu.Unlock()
	syncer.SyncOnce(ctx) // gen 5: miss (firstMiss=5)
	syncer.SyncOnce(ctx) // gen 6: miss (6-5=1 < 3)

	k, _ := store.LookupKeyByKID(ctx, kid)
	if k == nil {
		t.Error("key should still be active — grace period was reset when key reappeared")
	}
}
