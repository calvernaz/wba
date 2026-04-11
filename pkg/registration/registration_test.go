package registration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// withTenant injects an authenticated identity into the request context.
func withTenant(r *http.Request, tenantID string) *http.Request {
	ctx := authn.ContextWithIdentity(r.Context(), &authn.Identity{
		TenantID: tenantID,
		Method:   "test",
	})
	return r.WithContext(ctx)
}

func setupTest(t *testing.T) (*Handler, jwkutil.JWK, ed25519.PrivateKey, string) {
	t.Helper()
	store := keystore.NewMemoryStore()
	handler := NewHandler(store)

	pub, priv, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	privKey, _ := jwkutil.PrivateKeyFromJWK(priv)
	edPriv := privKey.(ed25519.PrivateKey)
	kid, _ := jwkutil.Thumbprint(pub)

	return handler, pub, edPriv, kid
}

func TestRegister_Success(t *testing.T) {
	handler, pub, priv, kid := setupTest(t)

	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)

	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body = %s", w.Code, w.Body.String())
	}

	var resp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &resp)

	if resp.KID != kid {
		t.Errorf("KID = %q, want %q", resp.KID, kid)
	}
	if resp.Domain != "acme-bot.com" {
		t.Errorf("Domain = %q, want %q", resp.Domain, "acme-bot.com")
	}
	if resp.AgentID == "" {
		t.Error("AgentID should not be empty")
	}
}

func TestRegister_BadProof(t *testing.T) {
	handler, pub, _, _ := setupTest(t)

	ts := time.Now().Unix()

	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        "invalid-proof-data",
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401; body = %s", w.Code, w.Body.String())
	}
}

func TestRegister_ExpiredTimestamp(t *testing.T) {
	handler, pub, priv, _ := setupTest(t)

	ts := time.Now().Add(-10 * time.Minute).Unix() // too old
	proof := CreateProof(priv, "acme-bot.com", ts)

	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 for expired timestamp", w.Code)
	}
}

func TestGetAgent(t *testing.T) {
	handler, pub, priv, _ := setupTest(t)

	// Register first
	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Get agent info
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq = withTenant(getReq, "tenant-1")
	getW := httptest.NewRecorder()
	handler.ServeHTTP(getW, getReq)

	if getW.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200; body = %s", getW.Code, getW.Body.String())
	}

	var info AgentInfoResponse
	json.Unmarshal(getW.Body.Bytes(), &info)

	if info.Agent.Domain != "acme-bot.com" {
		t.Errorf("Domain = %q, want %q", info.Agent.Domain, "acme-bot.com")
	}
	if len(info.Keys) != 1 {
		t.Errorf("Keys count = %d, want 1", len(info.Keys))
	}
}

func TestRotateKey(t *testing.T) {
	handler, pub, priv, _ := setupTest(t)

	// Register
	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Generate new key pair
	newPub, newPriv, _ := jwkutil.GenerateEd25519()
	newPrivKey, _ := jwkutil.PrivateKeyFromJWK(newPriv)
	newEdPriv := newPrivKey.(ed25519.PrivateKey)

	ts2 := time.Now().Unix()
	proof2 := CreateProof(newEdPriv, "acme-bot.com", ts2)

	rotateBody, _ := json.Marshal(RotateRequest{
		PublicKeyJWK: newPub,
		Proof:        proof2,
		Timestamp:    ts2,
	})

	rotateReq := httptest.NewRequest(http.MethodPost, "/v1/agents/"+regResp.AgentID+"/rotate", bytes.NewReader(rotateBody))
	rotateReq = withTenant(rotateReq, "tenant-1")
	rotateW := httptest.NewRecorder()
	handler.ServeHTTP(rotateW, rotateReq)

	if rotateW.Code != http.StatusOK {
		t.Fatalf("rotate status = %d, want 200; body = %s", rotateW.Code, rotateW.Body.String())
	}

	// Verify agent now has 2 keys
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq = withTenant(getReq, "tenant-1")
	getW := httptest.NewRecorder()
	handler.ServeHTTP(getW, getReq)

	var info AgentInfoResponse
	json.Unmarshal(getW.Body.Bytes(), &info)

	if len(info.Keys) != 2 {
		t.Errorf("Keys count = %d, want 2 (old + new)", len(info.Keys))
	}
}

func TestRevokeKey(t *testing.T) {
	handler, pub, priv, kid := setupTest(t)

	// Register
	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Revoke
	revokeReq := httptest.NewRequest(http.MethodDelete,
		"/v1/agents/"+regResp.AgentID+"/keys/"+kid, nil)
	revokeReq = withTenant(revokeReq, "tenant-1")
	revokeW := httptest.NewRecorder()
	handler.ServeHTTP(revokeW, revokeReq)

	if revokeW.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body = %s", revokeW.Code, revokeW.Body.String())
	}

	// Verify key is revoked (0 active keys)
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq = withTenant(getReq, "tenant-1")
	getW := httptest.NewRecorder()
	handler.ServeHTTP(getW, getReq)

	var info AgentInfoResponse
	json.Unmarshal(getW.Body.Bytes(), &info)

	if len(info.Keys) != 0 {
		t.Errorf("Keys count = %d, want 0 after revoke", len(info.Keys))
	}
}

func TestRevokeKey_WrongTenant(t *testing.T) {
	handler, pub, priv, kid := setupTest(t)

	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Try to revoke with wrong tenant — should get 404 (not 403, to avoid leaking existence)
	revokeReq := httptest.NewRequest(http.MethodDelete,
		"/v1/agents/"+regResp.AgentID+"/keys/"+kid, nil)
	revokeReq = withTenant(revokeReq, "wrong-tenant")
	revokeW := httptest.NewRecorder()
	handler.ServeHTTP(revokeW, revokeReq)

	if revokeW.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for wrong tenant", revokeW.Code)
	}
}

func TestRevokeKey_WrongAgentPath(t *testing.T) {
	handler, pub, priv, kid := setupTest(t)

	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	revokeReq := httptest.NewRequest(http.MethodDelete,
		"/v1/agents/wrong-agent/keys/"+kid, nil)
	revokeReq = withTenant(revokeReq, "tenant-1")
	revokeW := httptest.NewRecorder()
	handler.ServeHTTP(revokeW, revokeReq)

	if revokeW.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body = %s", revokeW.Code, revokeW.Body.String())
	}
}

func TestRegister_RollsBackAgentWhenStoreKeyFails(t *testing.T) {
	store := &failingKeyStore{
		Store:       keystore.NewMemoryStore(),
		storeKeyErr: errors.New("boom"),
	}
	handler := NewHandler(store)

	pub, priv, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	privKey, _ := jwkutil.PrivateKeyFromJWK(priv)
	edPriv := privKey.(ed25519.PrivateKey)

	ts := time.Now().Unix()
	proof := CreateProof(edPriv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body = %s", w.Code, w.Body.String())
	}

	if _, err := store.GetAgentByDomain(req.Context(), "acme-bot.com"); err == nil {
		t.Fatal("expected agent registration to be rolled back after StoreKey failure")
	}
	if store.deleteCalls != 1 {
		t.Fatalf("deleteCalls = %d, want 1", store.deleteCalls)
	}
}

type failingKeyStore struct {
	keystore.Store
	storeKeyErr error
	deleteCalls int
}

func (s *failingKeyStore) StoreKey(context.Context, keystore.StoredKey) error {
	return s.storeKeyErr
}

func (s *failingKeyStore) DeleteAgent(ctx context.Context, tenantID, agentID string) error {
	s.deleteCalls++
	return s.Store.DeleteAgent(ctx, tenantID, agentID)
}

func TestRegister_OversizedBody(t *testing.T) {
	store := keystore.NewMemoryStore()
	handler := NewHandler(store, WithMaxBodySize(256)) // 256 bytes limit

	// Build a valid JSON payload that exceeds 256 bytes
	bigName := string(bytes.Repeat([]byte("a"), 300))
	body, _ := json.Marshal(map[string]string{"agent_name": bigName})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413; body = %s", w.Code, w.Body.String())
	}
}

func TestRotate_OversizedBody(t *testing.T) {
	handler, pub, priv, _ := setupTest(t)

	// Register first (with default limit)
	ts := time.Now().Unix()
	proof := CreateProof(priv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Now create a handler with a tiny limit for the rotate test
	store := keystore.NewMemoryStore()
	tinyHandler := NewHandler(store, WithMaxBodySize(32))
	// We need the agent in this store too — use the original handler's store directly
	// Instead, just send oversized body to the original handler after lowering limit
	handler.maxBodySize = 32

	bigName := string(bytes.Repeat([]byte("b"), 100))
	bigBody, _ := json.Marshal(map[string]string{"agent_name": bigName})
	rotateReq := httptest.NewRequest(http.MethodPost, "/v1/agents/"+regResp.AgentID+"/rotate", bytes.NewReader(bigBody))
	rotateReq = withTenant(rotateReq, "tenant-1")
	rotateW := httptest.NewRecorder()
	handler.ServeHTTP(rotateW, rotateReq)

	if rotateW.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413; body = %s", rotateW.Code, rotateW.Body.String())
	}
	_ = tinyHandler // silence unused
}

func TestRegister_NormalBodyWithCustomLimit(t *testing.T) {
	store := keystore.NewMemoryStore()
	// Use a generous custom limit — normal registration should still work
	handler := NewHandler(store, WithMaxBodySize(8192))

	pub, priv, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	privKey, _ := jwkutil.PrivateKeyFromJWK(priv)
	edPriv := privKey.(ed25519.PrivateKey)

	ts := time.Now().Unix()
	proof := CreateProof(edPriv, "acme-bot.com", ts)
	body, _ := json.Marshal(RegisterRequest{
		AgentDomain:  "acme-bot.com",
		AgentName:    "Custom Limit Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withTenant(req, "tenant-1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 with custom limit; body = %s", w.Code, w.Body.String())
	}
}

func TestDefaultMaxBodySize(t *testing.T) {
	store := keystore.NewMemoryStore()
	handler := NewHandler(store)
	if handler.maxBodySize != DefaultMaxBodySize {
		t.Errorf("maxBodySize = %d, want %d", handler.maxBodySize, DefaultMaxBodySize)
	}
}
