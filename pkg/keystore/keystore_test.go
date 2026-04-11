package keystore

import (
	"context"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

func TestMemoryStore_AgentCRUD(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	agent := Agent{
		ID:       "agent-1",
		TenantID: "tenant-1",
		Domain:   "acme-bot.com",
		Name:     "ACME Bot",
	}

	// Create
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}

	// Get
	got, err := store.GetAgent(ctx, "tenant-1", "agent-1")
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if got.Domain != "acme-bot.com" {
		t.Errorf("Domain = %q, want %q", got.Domain, "acme-bot.com")
	}
	if got.Status != StatusActive {
		t.Errorf("Status = %q, want %q", got.Status, StatusActive)
	}

	// Get by domain
	got2, err := store.GetAgentByDomain(ctx, "acme-bot.com")
	if err != nil {
		t.Fatalf("GetAgentByDomain: %v", err)
	}
	if got2.ID != "agent-1" {
		t.Errorf("ID = %q, want %q", got2.ID, "agent-1")
	}

	// List
	agents, err := store.ListAgents(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 1 {
		t.Errorf("ListAgents returned %d, want 1", len(agents))
	}

	// Update status
	if err := store.UpdateAgentStatus(ctx, "tenant-1", "agent-1", StatusSuspended); err != nil {
		t.Fatalf("UpdateAgentStatus: %v", err)
	}
	got3, _ := store.GetAgent(ctx, "tenant-1", "agent-1")
	if got3.Status != StatusSuspended {
		t.Errorf("Status = %q, want %q", got3.Status, StatusSuspended)
	}
}

func TestMemoryStore_DuplicateAgent(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	agent := Agent{ID: "a1", TenantID: "t1", Domain: "bot.com"}
	store.CreateAgent(ctx, agent)

	// Duplicate ID
	if err := store.CreateAgent(ctx, agent); err == nil {
		t.Error("expected error for duplicate agent ID")
	}

	// Duplicate domain
	agent2 := Agent{ID: "a2", TenantID: "t1", Domain: "bot.com"}
	if err := store.CreateAgent(ctx, agent2); err == nil {
		t.Error("expected error for duplicate domain")
	}
}

func TestMemoryStore_TenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	store.CreateAgent(ctx, Agent{ID: "a1", TenantID: "t1", Domain: "bot1.com"})
	store.CreateAgent(ctx, Agent{ID: "a2", TenantID: "t2", Domain: "bot2.com"})

	// Tenant 1 cannot see Tenant 2's agent
	if _, err := store.GetAgent(ctx, "t1", "a2"); err == nil {
		t.Error("expected error: tenant 1 should not access tenant 2's agent")
	}

	// List returns only tenant's own agents
	list, _ := store.ListAgents(ctx, "t1")
	if len(list) != 1 || list[0].ID != "a1" {
		t.Errorf("ListAgents for t1: got %d agents, want 1 with ID a1", len(list))
	}
}

func TestMemoryStore_KeyLifecycle(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}

	kid, _ := jwkutil.Thumbprint(pub)

	key := StoredKey{
		KID:       kid,
		AgentID:   "agent-1",
		TenantID:  "tenant-1",
		PublicKey:  pub,
		NotBefore: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}

	// Store
	if err := store.StoreKey(ctx, key); err != nil {
		t.Fatalf("StoreKey: %v", err)
	}

	// Get
	got, err := store.GetKey(ctx, kid)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	if got.KID != kid {
		t.Errorf("KID = %q, want %q", got.KID, kid)
	}
	if !got.Active {
		t.Error("expected key to be active")
	}

	// Lookup
	looked, err := store.LookupKeyByKID(ctx, kid)
	if err != nil {
		t.Fatalf("LookupKeyByKID: %v", err)
	}
	if looked == nil {
		t.Fatal("LookupKeyByKID returned nil for valid key")
	}

	// Revoke
	if err := store.RevokeKey(ctx, kid); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}

	// After revoke, lookup returns nil
	looked2, err := store.LookupKeyByKID(ctx, kid)
	if err != nil {
		t.Fatalf("LookupKeyByKID after revoke: %v", err)
	}
	if looked2 != nil {
		t.Error("expected nil for revoked key")
	}
}

func TestMemoryStore_ExpiredKeyNotReturned(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	pub, _, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)

	key := StoredKey{
		KID:       kid,
		AgentID:   "agent-1",
		TenantID:  "tenant-1",
		PublicKey:  pub,
		NotBefore: time.Now().Add(-48 * time.Hour),
		ExpiresAt: time.Now().Add(-1 * time.Hour), // expired
	}
	store.StoreKey(ctx, key)

	// LookupKeyByKID should return nil for expired keys
	got, err := store.LookupKeyByKID(ctx, kid)
	if err != nil {
		t.Fatalf("LookupKeyByKID: %v", err)
	}
	if got != nil {
		t.Error("expected nil for expired key")
	}

	// GetActiveKeys should also skip expired keys
	keys, err := store.GetActiveKeys(ctx, "agent-1")
	if err != nil {
		t.Fatalf("GetActiveKeys: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("GetActiveKeys returned %d, want 0 (expired)", len(keys))
	}
}

func TestMemoryStore_MultipleActiveKeys(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	var kids []string
	for i := 0; i < 3; i++ {
		pub, _, _ := jwkutil.GenerateEd25519()
		kid, _ := jwkutil.Thumbprint(pub)
		kids = append(kids, kid)
		store.StoreKey(ctx, StoredKey{
			KID:       kid,
			AgentID:   "agent-1",
			TenantID:  "tenant-1",
			PublicKey:  pub,
			NotBefore: time.Now().Add(-time.Hour),
			ExpiresAt: time.Now().Add(24 * time.Hour),
		})
	}

	keys, _ := store.GetActiveKeys(ctx, "agent-1")
	if len(keys) != 3 {
		t.Errorf("GetActiveKeys returned %d, want 3", len(keys))
	}
}
