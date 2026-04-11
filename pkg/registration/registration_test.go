package registration

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        "invalid-proof-data",
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Get agent info
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq.Header.Set("X-Tenant-ID", "tenant-1")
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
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
	rotateReq.Header.Set("X-Tenant-ID", "tenant-1")
	rotateW := httptest.NewRecorder()
	handler.ServeHTTP(rotateW, rotateReq)

	if rotateW.Code != http.StatusOK {
		t.Fatalf("rotate status = %d, want 200; body = %s", rotateW.Code, rotateW.Body.String())
	}

	// Verify agent now has 2 keys
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq.Header.Set("X-Tenant-ID", "tenant-1")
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Revoke
	revokeReq := httptest.NewRequest(http.MethodDelete,
		"/v1/agents/"+regResp.AgentID+"/keys/"+kid, nil)
	revokeReq.Header.Set("X-Tenant-ID", "tenant-1")
	revokeW := httptest.NewRecorder()
	handler.ServeHTTP(revokeW, revokeReq)

	if revokeW.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body = %s", revokeW.Code, revokeW.Body.String())
	}

	// Verify key is revoked (0 active keys)
	getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/"+regResp.AgentID, nil)
	getReq.Header.Set("X-Tenant-ID", "tenant-1")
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
		TenantID:     "tenant-1",
		AgentDomain:  "acme-bot.com",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var regResp RegisterResponse
	json.Unmarshal(w.Body.Bytes(), &regResp)

	// Try to revoke with wrong tenant
	revokeReq := httptest.NewRequest(http.MethodDelete,
		"/v1/agents/"+regResp.AgentID+"/keys/"+kid, nil)
	revokeReq.Header.Set("X-Tenant-ID", "wrong-tenant")
	revokeW := httptest.NewRecorder()
	handler.ServeHTTP(revokeW, revokeReq)

	if revokeW.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for wrong tenant", revokeW.Code)
	}
}
