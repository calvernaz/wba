//go:build integration

package keystore_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// dsn returns the test PostgreSQL DSN from the environment or a default.
func dsn() string {
	if v := os.Getenv("WBA_TEST_DSN"); v != "" {
		return v
	}
	return "postgres://wba:wba@localhost:5432/wba?sslmode=disable"
}

func openStore(t *testing.T) *keystore.PostgresStore {
	t.Helper()
	store, err := keystore.NewPostgresStore(dsn())
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// cleanup removes test data created during the test.
func cleanup(t *testing.T, store *keystore.PostgresStore, agentIDs []string) {
	t.Helper()
	ctx := context.Background()
	for _, id := range agentIDs {
		// Keys have a foreign key to agents, so they'll be left if we
		// delete agent first — delete keys for agent first via revoke.
		keys, _ := store.GetActiveKeys(ctx, id)
		for _, k := range keys {
			store.RevokeKey(ctx, k.KID)
		}
	}
}

func TestPostgres_AgentCRUD(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()

	agent := keystore.Agent{
		ID:       "integ-agent-" + time.Now().Format("150405"),
		TenantID: "integ-tenant-1",
		Domain:   "integ-bot-" + time.Now().Format("150405") + ".com",
		Name:     "Integration Bot",
	}
	t.Cleanup(func() {
		store.DeleteAgent(ctx, agent.TenantID, agent.ID)
	})

	// Create
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}

	// Get
	got, err := store.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if got.Domain != agent.Domain {
		t.Errorf("Domain = %q, want %q", got.Domain, agent.Domain)
	}
	if got.Status != keystore.StatusActive {
		t.Errorf("Status = %q, want %q", got.Status, keystore.StatusActive)
	}

	// Get by domain
	got2, err := store.GetAgentByDomain(ctx, agent.Domain)
	if err != nil {
		t.Fatalf("GetAgentByDomain: %v", err)
	}
	if got2.ID != agent.ID {
		t.Errorf("ID = %q, want %q", got2.ID, agent.ID)
	}

	// List
	agents, err := store.ListAgents(ctx, agent.TenantID)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	found := false
	for _, a := range agents {
		if a.ID == agent.ID {
			found = true
		}
	}
	if !found {
		t.Error("ListAgents did not include the created agent")
	}

	// Update status
	if err := store.UpdateAgentStatus(ctx, agent.TenantID, agent.ID, keystore.StatusSuspended); err != nil {
		t.Fatalf("UpdateAgentStatus: %v", err)
	}
	got3, _ := store.GetAgent(ctx, agent.TenantID, agent.ID)
	if got3.Status != keystore.StatusSuspended {
		t.Errorf("Status = %q, want %q", got3.Status, keystore.StatusSuspended)
	}

	// Delete
	if err := store.DeleteAgent(ctx, agent.TenantID, agent.ID); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
	if _, err := store.GetAgent(ctx, agent.TenantID, agent.ID); err == nil {
		t.Error("expected error after delete, got nil")
	}
}

func TestPostgres_KeyLifecycle(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()

	agentID := "integ-key-agent-" + time.Now().Format("150405")
	agent := keystore.Agent{
		ID:       agentID,
		TenantID: "integ-tenant-1",
		Domain:   "integ-key-bot-" + time.Now().Format("150405") + ".com",
		Name:     "Key Lifecycle Bot",
	}
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	t.Cleanup(func() {
		// Clean up keys then agent
		keys, _ := store.GetActiveKeys(ctx, agentID)
		for _, k := range keys {
			store.RevokeKey(ctx, k.KID)
		}
		store.DeleteAgent(ctx, agent.TenantID, agentID)
	})

	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	kid, _ := jwkutil.Thumbprint(pub)

	storedKey := keystore.StoredKey{
		KID:       kid,
		AgentID:   agentID,
		TenantID:  agent.TenantID,
		PublicKey:  jwkutil.PublicJWK(pub),
		NotBefore: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}

	// Store key
	if err := store.StoreKey(ctx, storedKey); err != nil {
		t.Fatalf("StoreKey: %v", err)
	}

	// Get key
	got, err := store.GetKey(ctx, kid)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	if got.KID != kid {
		t.Errorf("KID = %q, want %q", got.KID, kid)
	}
	if !got.Active {
		t.Error("key should be active")
	}
	if got.PublicKey.KTY != "OKP" {
		t.Errorf("KTY = %q, want OKP", got.PublicKey.KTY)
	}

	// Lookup by KID (active + valid time window)
	looked, err := store.LookupKeyByKID(ctx, kid)
	if err != nil {
		t.Fatalf("LookupKeyByKID: %v", err)
	}
	if looked == nil {
		t.Fatal("LookupKeyByKID returned nil for valid key")
	}

	// GetActiveKeys
	activeKeys, err := store.GetActiveKeys(ctx, agentID)
	if err != nil {
		t.Fatalf("GetActiveKeys: %v", err)
	}
	if len(activeKeys) != 1 {
		t.Errorf("GetActiveKeys = %d, want 1", len(activeKeys))
	}

	// GetKeysByTenant
	tenantKeys, err := store.GetKeysByTenant(ctx, agent.TenantID)
	if err != nil {
		t.Fatalf("GetKeysByTenant: %v", err)
	}
	found := false
	for _, k := range tenantKeys {
		if k.KID == kid {
			found = true
		}
	}
	if !found {
		t.Error("GetKeysByTenant did not include the stored key")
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

	// GetActiveKeys returns empty after revoke
	activeKeys2, _ := store.GetActiveKeys(ctx, agentID)
	if len(activeKeys2) != 0 {
		t.Errorf("GetActiveKeys after revoke = %d, want 0", len(activeKeys2))
	}
}

func TestPostgres_TenantIsolation(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()

	ts := time.Now().Format("150405")
	agent1 := keystore.Agent{
		ID: "integ-iso-1-" + ts, TenantID: "integ-t1-" + ts,
		Domain: "integ-iso1-" + ts + ".com", Name: "Bot 1",
	}
	agent2 := keystore.Agent{
		ID: "integ-iso-2-" + ts, TenantID: "integ-t2-" + ts,
		Domain: "integ-iso2-" + ts + ".com", Name: "Bot 2",
	}
	store.CreateAgent(ctx, agent1)
	store.CreateAgent(ctx, agent2)
	t.Cleanup(func() {
		store.DeleteAgent(ctx, agent1.TenantID, agent1.ID)
		store.DeleteAgent(ctx, agent2.TenantID, agent2.ID)
	})

	// Tenant 1 cannot see tenant 2's agent
	if _, err := store.GetAgent(ctx, agent1.TenantID, agent2.ID); err == nil {
		t.Error("tenant isolation violated: t1 can see t2's agent")
	}

	// List returns only own agents
	list, _ := store.ListAgents(ctx, agent1.TenantID)
	for _, a := range list {
		if a.TenantID != agent1.TenantID {
			t.Errorf("ListAgents returned agent from wrong tenant: %s", a.TenantID)
		}
	}
}

func TestPostgres_DuplicateDomain(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()

	ts := time.Now().Format("150405.000")
	domain := "integ-dup-" + ts + ".com"
	agent1 := keystore.Agent{
		ID: "integ-dup1-" + ts, TenantID: "integ-t1", Domain: domain, Name: "Bot",
	}
	if err := store.CreateAgent(ctx, agent1); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	t.Cleanup(func() {
		store.DeleteAgent(ctx, agent1.TenantID, agent1.ID)
	})

	// Duplicate domain should fail
	agent2 := keystore.Agent{
		ID: "integ-dup2-" + ts, TenantID: "integ-t1", Domain: domain, Name: "Bot 2",
	}
	if err := store.CreateAgent(ctx, agent2); err == nil {
		t.Error("expected error for duplicate domain")
		store.DeleteAgent(ctx, agent2.TenantID, agent2.ID)
	}
}
