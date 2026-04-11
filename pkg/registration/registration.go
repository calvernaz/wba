// Package registration implements the WBA agent registration API.
//
// It provides endpoints for:
//   - POST /v1/agents/register — register a new agent with proof of possession
//   - POST /v1/agents/{id}/rotate — add a new key (key rotation)
//   - GET  /v1/agents/{id} — get agent status and active keys
//   - DELETE /v1/agents/{id}/keys/{kid} — revoke a key
package registration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// DefaultKeyLifetime is the default validity period for new keys.
const DefaultKeyLifetime = 90 * 24 * time.Hour // 90 days

// DefaultMaxBodySize is the maximum request body size for registration endpoints (64 KB).
const DefaultMaxBodySize int64 = 64 << 10

// Handler handles registration API requests.
type Handler struct {
	store       keystore.Store
	log         *slog.Logger
	mux         *http.ServeMux
	maxBodySize int64
}

// NewHandler creates a registration API handler.
func NewHandler(store keystore.Store, opts ...HandlerOption) *Handler {
	h := &Handler{store: store, log: slog.Default(), maxBodySize: DefaultMaxBodySize}
	for _, o := range opts {
		o(h)
	}
	h.log = h.log.With("component", "registration")
	h.mux = http.NewServeMux()
	h.mux.HandleFunc("POST /v1/agents/register", h.handleRegister)
	h.mux.HandleFunc("POST /v1/agents/{id}/rotate", h.handleRotate)
	h.mux.HandleFunc("GET /v1/agents/{id}", h.handleGetAgent)
	h.mux.HandleFunc("DELETE /v1/agents/{id}/keys/{kid}", h.handleRevokeKey)
	return h
}

// HandlerOption configures a registration Handler.
type HandlerOption func(*Handler)

// WithLogger sets the logger for the registration handler.
func WithLogger(l *slog.Logger) HandlerOption {
	return func(h *Handler) { h.log = l }
}

// WithMaxBodySize sets the maximum request body size for POST endpoints.
func WithMaxBodySize(n int64) HandlerOption {
	return func(h *Handler) { h.maxBodySize = n }
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

// RegisterRequest is the JSON body for agent registration.
type RegisterRequest struct {
	AgentDomain  string      `json:"agent_domain"`
	AgentName    string      `json:"agent_name"`
	PublicKeyJWK jwkutil.JWK `json:"public_key_jwk"`
	// Proof: base64url-encoded signature over the challenge (agent_domain + "|" + timestamp)
	Proof     string `json:"proof"`
	Timestamp int64  `json:"timestamp"`
}

// RegisterResponse is returned after successful registration.
type RegisterResponse struct {
	AgentID string `json:"agent_id"`
	KID     string `json:"kid"`
	Domain  string `json:"domain"`
	// Challenge body for the client to sign (for directory self-signature).
	DirectoryChallenge string `json:"directory_challenge,omitempty"`
}

// RotateRequest is the JSON body for key rotation.
type RotateRequest struct {
	PublicKeyJWK jwkutil.JWK `json:"public_key_jwk"`
	Proof        string      `json:"proof"`
	Timestamp    int64       `json:"timestamp"`
}

// AgentInfoResponse is returned by GET /v1/agents/{id}.
type AgentInfoResponse struct {
	Agent keystore.Agent       `json:"agent"`
	Keys  []KeyInfo            `json:"keys"`
}

// KeyInfo is a summary of a stored key.
type KeyInfo struct {
	KID       string    `json:"kid"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
	Active    bool      `json:"active"`
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBodySize)
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isMaxBytesError(err) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if req.AgentDomain == "" {
		writeError(w, http.StatusBadRequest, "agent_domain is required")
		return
	}
	if req.PublicKeyJWK.KTY == "" {
		writeError(w, http.StatusBadRequest, "public_key_jwk is required")
		return
	}

	// Tenant ID from authenticated identity
	id := authn.IdentityFromContext(r.Context())
	if id == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tenantID := id.TenantID

	// Verify proof of possession
	if err := verifyProof(req.PublicKeyJWK, req.AgentDomain, req.Timestamp, req.Proof); err != nil {
		writeError(w, http.StatusUnauthorized, "proof of possession failed: "+err.Error())
		return
	}

	// Compute KID (JWK Thumbprint)
	kid, err := jwkutil.Thumbprint(req.PublicKeyJWK)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid public key: "+err.Error())
		return
	}

	// Generate agent ID
	agentID := generateID()

	// Create agent
	agent := keystore.Agent{
		ID:       agentID,
		TenantID: tenantID,
		Domain:   req.AgentDomain,
		Name:     req.AgentName,
		Status:   keystore.StatusActive,
	}
	if err := h.store.CreateAgent(r.Context(), agent); err != nil {
		writeError(w, http.StatusConflict, "registration failed: "+err.Error())
		return
	}

	// Store key
	now := time.Now()
	storedKey := keystore.StoredKey{
		KID:       kid,
		AgentID:   agentID,
		TenantID:  tenantID,
		PublicKey:  jwkutil.PublicJWK(req.PublicKeyJWK),
		NotBefore: now,
		ExpiresAt: now.Add(DefaultKeyLifetime),
	}
	if err := h.store.StoreKey(r.Context(), storedKey); err != nil {
		if rollbackErr := h.store.DeleteAgent(r.Context(), tenantID, agentID); rollbackErr != nil {
			h.log.Error("failed to roll back agent after key storage failure",
				"agent_id", agentID, "tenant_id", tenantID, "rollback_error", rollbackErr)
			writeError(w, http.StatusInternalServerError, "failed to store key: "+err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to store key: "+err.Error())
		return
	}

	h.log.Info("agent registered",
		"agent_id", agentID, "domain", req.AgentDomain,
		"tenant_id", tenantID, "kid", kid)

	resp := RegisterResponse{
		AgentID: agentID,
		KID:     kid,
		Domain:  req.AgentDomain,
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleRotate(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")

	id := authn.IdentityFromContext(r.Context())
	if id == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tenantID := id.TenantID

	agent, err := h.store.GetAgent(r.Context(), tenantID, agentID)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	var req RotateRequest
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if isMaxBytesError(err) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	// Verify proof of possession for the new key
	if err := verifyProof(req.PublicKeyJWK, agent.Domain, req.Timestamp, req.Proof); err != nil {
		writeError(w, http.StatusUnauthorized, "proof of possession failed: "+err.Error())
		return
	}

	kid, err := jwkutil.Thumbprint(req.PublicKeyJWK)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid public key: "+err.Error())
		return
	}

	now := time.Now()
	storedKey := keystore.StoredKey{
		KID:       kid,
		AgentID:   agentID,
		TenantID:  tenantID,
		PublicKey:  jwkutil.PublicJWK(req.PublicKeyJWK),
		NotBefore: now,
		ExpiresAt: now.Add(DefaultKeyLifetime),
	}
	if err := h.store.StoreKey(r.Context(), storedKey); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store key: "+err.Error())
		return
	}

	h.log.Info("key rotated",
		"agent_id", agentID, "tenant_id", tenantID, "kid", kid)

	writeJSON(w, http.StatusOK, map[string]string{
		"kid":      kid,
		"agent_id": agentID,
		"status":   "rotated",
	})
}

func (h *Handler) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	id := authn.IdentityFromContext(r.Context())
	if id == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tenantID := id.TenantID

	agent, err := h.store.GetAgent(r.Context(), tenantID, agentID)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	keys, err := h.store.GetActiveKeys(r.Context(), agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get keys")
		return
	}

	var keyInfos []KeyInfo
	for _, k := range keys {
		keyInfos = append(keyInfos, KeyInfo{
			KID:       k.KID,
			NotBefore: k.NotBefore,
			ExpiresAt: k.ExpiresAt,
			Active:    k.Active,
		})
	}

	writeJSON(w, http.StatusOK, AgentInfoResponse{
		Agent: *agent,
		Keys:  keyInfos,
	})
}

func (h *Handler) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	kid := r.PathValue("kid")
	id := authn.IdentityFromContext(r.Context())
	if id == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tenantID := id.TenantID

	// Verify the key belongs to the tenant (404 hides existence from other tenants)
	key, err := h.store.GetKey(r.Context(), kid)
	if err != nil {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	if key.TenantID != tenantID {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	if key.AgentID != agentID {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}

	if err := h.store.RevokeKey(r.Context(), kid); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke key")
		return
	}

	h.log.Info("key revoked",
		"kid", kid, "tenant_id", tenantID)

	writeJSON(w, http.StatusOK, map[string]string{
		"kid":    kid,
		"status": "revoked",
	})
}

// verifyProof verifies proof of possession.
// The client signs: domain + "|" + timestamp (as string).
func verifyProof(pubJWK jwkutil.JWK, domain string, timestamp int64, proofB64 string) error {
	if proofB64 == "" {
		return fmt.Errorf("proof is required")
	}

	// Check timestamp freshness (within 5 minutes)
	now := time.Now().Unix()
	if abs(now-timestamp) > 300 {
		return fmt.Errorf("timestamp too old or too far in future")
	}

	// Decode proof
	proofBytes, err := base64.RawURLEncoding.DecodeString(proofB64)
	if err != nil {
		return fmt.Errorf("invalid proof encoding: %w", err)
	}

	// Extract public key
	cryptoPub, err := jwkutil.PublicKeyFromJWK(pubJWK)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	edPub, ok := cryptoPub.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("only Ed25519 keys are supported")
	}

	// Build challenge message
	message := fmt.Sprintf("%s|%d", domain, timestamp)

	if !ed25519.Verify(edPub, []byte(message), proofBytes) {
		return fmt.Errorf("signature verification failed")
	}

	return nil
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// CreateProof creates a proof of possession for testing/CLI use.
func CreateProof(privKey ed25519.PrivateKey, domain string, timestamp int64) string {
	message := fmt.Sprintf("%s|%d", domain, timestamp)
	sig := ed25519.Sign(privKey, []byte(message))
	return base64.RawURLEncoding.EncodeToString(sig)
}

// AgentIDFromPath extracts the agent ID from paths like /v1/agents/{id}/*.
func AgentIDFromPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) >= 3 && parts[0] == "v1" && parts[1] == "agents" {
		return parts[2]
	}
	return ""
}
