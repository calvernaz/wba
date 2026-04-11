// Package admin provides the admin dashboard API for the WBA platform.
//
// It exposes REST endpoints under /admin/v1/ for managing tenants,
// agents, keys, and API keys. Authentication uses a simple session
// token (extensible to OIDC/OAuth 2.0).
package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// TenantStore abstracts tenant persistence for the admin API.
type TenantStore interface {
	ListTenants(limit, offset int) ([]Tenant, int, error)
	GetTenant(id string) (*Tenant, error)
	CreateTenant(t Tenant) error
	UpdateTenant(id string, updates TenantUpdate) error
}

// Tenant represents a platform tenant.
type Tenant struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	AgentCount int       `json:"agent_count,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// TenantUpdate holds mutable fields for tenant updates.
type TenantUpdate struct {
	Name   *string `json:"name,omitempty"`
	Status *string `json:"status,omitempty"`
}

// Config holds the admin handler dependencies.
type Config struct {
	KeyStore    keystore.Store
	APIKeyStore authn.APIKeyStore
	TenantStore TenantStore
	Logger      *slog.Logger

	// ServerDomain is the managed directory server's domain.
	// Used as default when agents are registered without an explicit domain.
	ServerDomain string

	// Admin credentials (simple username/password for now).
	AdminUser string
	AdminPass string
}

// Handler serves the admin API.
type Handler struct {
	cfg Config
	mux *http.ServeMux
	log *slog.Logger

	// Session tokens (in-memory; extensible to Redis/DB).
	sessions sync.Map // token → sessionInfo
}

type sessionInfo struct {
	user      string
	createdAt time.Time
}

const sessionTTL = 8 * time.Hour

// NewHandler creates a new admin API handler.
func NewHandler(cfg Config) *Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	h := &Handler{
		cfg: cfg,
		log: cfg.Logger.With("component", "admin"),
	}
	h.mux = http.NewServeMux()
	h.routes()
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) routes() {
	// Auth (public)
	h.mux.HandleFunc("POST /admin/v1/auth/login", h.handleLogin)

	// Protected routes
	h.mux.HandleFunc("GET /admin/v1/auth/me", h.requireAuth(h.handleMe))
	h.mux.HandleFunc("GET /admin/v1/stats", h.requireAuth(h.handleStats))

	// Tenants
	h.mux.HandleFunc("GET /admin/v1/tenants", h.requireAuth(h.handleListTenants))
	h.mux.HandleFunc("POST /admin/v1/tenants", h.requireAuth(h.handleCreateTenant))
	h.mux.HandleFunc("GET /admin/v1/tenants/{id}", h.requireAuth(h.handleGetTenant))
	h.mux.HandleFunc("PATCH /admin/v1/tenants/{id}", h.requireAuth(h.handleUpdateTenant))

	// Agents
	h.mux.HandleFunc("GET /admin/v1/tenants/{id}/agents", h.requireAuth(h.handleListAgents))
	h.mux.HandleFunc("POST /admin/v1/tenants/{id}/agents", h.requireAuth(h.handleCreateAgent))
	h.mux.HandleFunc("GET /admin/v1/tenants/{tenantID}/agents/{agentID}", h.requireAuth(h.handleGetAgent))
	h.mux.HandleFunc("PATCH /admin/v1/tenants/{tenantID}/agents/{agentID}", h.requireAuth(h.handleUpdateAgent))

	// Keys
	h.mux.HandleFunc("POST /admin/v1/tenants/{tenantID}/agents/{agentID}/keys", h.requireAuth(h.handleUploadKey))
	h.mux.HandleFunc("DELETE /admin/v1/tenants/{tenantID}/agents/{agentID}/keys/{kid}", h.requireAuth(h.handleRevokeKey))

	// API Keys
	h.mux.HandleFunc("GET /admin/v1/tenants/{id}/api-keys", h.requireAuth(h.handleListAPIKeys))
	h.mux.HandleFunc("POST /admin/v1/tenants/{id}/api-keys", h.requireAuth(h.handleCreateAPIKey))
	h.mux.HandleFunc("PATCH /admin/v1/tenants/{id}/api-keys/{keyID}/revoke", h.requireAuth(h.handleRevokeAPIKey))
	h.mux.HandleFunc("DELETE /admin/v1/tenants/{id}/api-keys/{keyID}", h.requireAuth(h.handleDeleteAPIKey))
}

// --- Auth middleware -------------------------------------------------------

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" || token == r.Header.Get("Authorization") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		val, ok := h.sessions.Load(token)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid session"})
			return
		}
		sess := val.(sessionInfo)
		if time.Since(sess.createdAt) > sessionTTL {
			h.sessions.Delete(token)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session expired"})
			return
		}
		next(w, r)
	}
}

// --- Auth endpoints --------------------------------------------------------

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	if req.Username != h.cfg.AdminUser || req.Password != h.cfg.AdminPass {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	token := generateToken()
	h.sessions.Store(token, sessionInfo{user: req.Username, createdAt: time.Now()})

	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"user": h.cfg.AdminUser, "role": "admin"})
}

// --- Stats -----------------------------------------------------------------

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Collect stats from tenant store
	tenants, totalTenants, _ := h.cfg.TenantStore.ListTenants(1000, 0)
	activeTenants := 0
	for _, t := range tenants {
		if t.Status == "active" {
			activeTenants++
		}
	}

	// Collect agent stats across all tenants
	totalAgents, activeAgents := 0, 0
	totalKeys, activeKeys, expiringSoon := 0, 0, 0
	var recentAgents []map[string]any
	soonThreshold := time.Now().Add(7 * 24 * time.Hour)

	for _, t := range tenants {
		agents, err := h.cfg.KeyStore.ListAgents(ctx, t.ID)
		if err != nil {
			continue
		}
		for _, a := range agents {
			totalAgents++
			if a.Status == keystore.StatusActive {
				activeAgents++
			}
			keys, err := h.cfg.KeyStore.GetActiveKeys(ctx, a.ID)
			if err != nil {
				continue
			}
			for _, k := range keys {
				totalKeys++
				if k.Active && time.Now().Before(k.ExpiresAt) {
					activeKeys++
					if k.ExpiresAt.Before(soonThreshold) {
						expiringSoon++
					}
				}
			}
			if len(recentAgents) < 10 {
				recentAgents = append(recentAgents, map[string]any{
					"id":         a.ID,
					"domain":     a.Domain,
					"tenant_id":  a.TenantID,
					"status":     a.Status,
					"created_at": a.CreatedAt,
				})
			}
		}
	}

	// API key stats
	totalAPIKeys, activeAPIKeys := 0, 0
	for _, t := range tenants {
		keys, err := h.cfg.APIKeyStore.ListAPIKeys(ctx, t.ID)
		if err != nil {
			continue
		}
		for _, k := range keys {
			totalAPIKeys++
			if k.Status == "active" {
				activeAPIKeys++
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"tenants":       map[string]int{"total": totalTenants, "active": activeTenants},
		"agents":        map[string]int{"total": totalAgents, "active": activeAgents},
		"keys":          map[string]int{"total": totalKeys, "active": activeKeys, "expiring_soon": expiringSoon},
		"api_keys":      map[string]int{"total": totalAPIKeys, "active": activeAPIKeys},
		"recent_agents": recentAgents,
	})
}

// --- Tenant endpoints ------------------------------------------------------

func (h *Handler) handleListTenants(w http.ResponseWriter, r *http.Request) {
	tenants, total, err := h.cfg.TenantStore.ListTenants(50, 0)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list tenants"})
		return
	}

	// Enrich with agent counts
	for i := range tenants {
		agents, err := h.cfg.KeyStore.ListAgents(r.Context(), tenants[i].ID)
		if err == nil {
			tenants[i].AgentCount = len(agents)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"tenants":     tenants,
		"total":       total,
		"total_pages": (total + 49) / 50,
	})
}

func (h *Handler) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}

	id := generateShortID()
	t := Tenant{
		ID:        id,
		Name:      req.Name,
		Status:    "active",
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := h.cfg.TenantStore.CreateTenant(t); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create tenant"})
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (h *Handler) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := h.cfg.TenantStore.GetTenant(id)
	if err != nil || t == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (h *Handler) handleUpdateTenant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var updates TenantUpdate
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if err := h.cfg.TenantStore.UpdateTenant(id, updates); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update tenant"})
		return
	}
	t, _ := h.cfg.TenantStore.GetTenant(id)
	writeJSON(w, http.StatusOK, t)
}

// --- Agent endpoints -------------------------------------------------------

func (h *Handler) handleListAgents(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	agents, err := h.cfg.KeyStore.ListAgents(r.Context(), tenantID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list agents"})
		return
	}

	type agentResponse struct {
		keystore.Agent
		KeyCount int `json:"key_count"`
	}
	result := make([]agentResponse, 0, len(agents))
	for _, a := range agents {
		keys, _ := h.cfg.KeyStore.GetActiveKeys(r.Context(), a.ID)
		result = append(result, agentResponse{Agent: a, KeyCount: len(keys)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": result})
}

func (h *Handler) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	var req struct {
		Domain       string       `json:"domain"`
		Name         string       `json:"name"`
		Description  string       `json:"description"`
		PublicKeyJWK *jwkutil.JWK `json:"public_key_jwk,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if req.Domain == "" {
		req.Domain = h.cfg.ServerDomain
	}

	idBytes := make([]byte, 12)
	rand.Read(idBytes)
	now := time.Now()

	agent := keystore.Agent{
		ID:          base64.RawURLEncoding.EncodeToString(idBytes),
		TenantID:    tenantID,
		Domain:      req.Domain,
		Name:        req.Name,
		Description: req.Description,
		Status:      keystore.StatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := h.cfg.KeyStore.CreateAgent(r.Context(), agent); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create agent"})
		return
	}

	resp := map[string]any{
		"id":          agent.ID,
		"tenant_id":   agent.TenantID,
		"domain":      agent.Domain,
		"name":        agent.Name,
		"description": agent.Description,
		"status":      agent.Status,
		"created_at":  agent.CreatedAt,
	}

	// If a public key was provided, store it
	if req.PublicKeyJWK != nil && req.PublicKeyJWK.KTY != "" {
		kid, err := jwkutil.Thumbprint(*req.PublicKeyJWK)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid public key: " + err.Error()})
			return
		}
		storedKey := keystore.StoredKey{
			KID:       kid,
			AgentID:   agent.ID,
			TenantID:  tenantID,
			PublicKey:  jwkutil.PublicJWK(*req.PublicKeyJWK),
			NotBefore: now,
			ExpiresAt: now.Add(90 * 24 * time.Hour),
			Active:    true,
			CreatedAt: now,
		}
		if err := h.cfg.KeyStore.StoreKey(r.Context(), storedKey); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "agent created but failed to store key: " + err.Error()})
			return
		}
		resp["kid"] = kid
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantID")
	agentID := r.PathValue("agentID")
	agent, err := h.cfg.KeyStore.GetAgent(r.Context(), tenantID, agentID)
	if err != nil || agent == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	keys, _ := h.cfg.KeyStore.GetActiveKeys(r.Context(), agentID)
	// Include revoked/expired keys too
	allKeys, _ := h.cfg.KeyStore.GetKeysByTenant(r.Context(), tenantID)
	var agentKeys []keystore.StoredKey
	for _, k := range allKeys {
		if k.AgentID == agentID {
			agentKeys = append(agentKeys, k)
		}
	}
	if agentKeys == nil {
		agentKeys = make([]keystore.StoredKey, 0)
	}
	_ = keys // not needed since we use allKeys filtered

	writeJSON(w, http.StatusOK, map[string]any{
		"id":          agent.ID,
		"tenant_id":   agent.TenantID,
		"domain":      agent.Domain,
		"name":        agent.Name,
		"description": agent.Description,
		"status":      agent.Status,
		"created_at":  agent.CreatedAt,
		"updated_at":  agent.UpdatedAt,
		"keys":        agentKeys,
	})
}

func (h *Handler) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantID")
	agentID := r.PathValue("agentID")
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if req.Status != "active" && req.Status != "suspended" && req.Status != "revoked" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
		return
	}
	if err := h.cfg.KeyStore.UpdateAgentStatus(r.Context(), tenantID, agentID, keystore.AgentStatus(req.Status)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update agent"})
		return
	}
	agent, _ := h.cfg.KeyStore.GetAgent(r.Context(), tenantID, agentID)
	writeJSON(w, http.StatusOK, agent)
}

// --- Key endpoints ---------------------------------------------------------

func (h *Handler) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	kid := r.PathValue("kid")
	if err := h.cfg.KeyStore.RevokeKey(r.Context(), kid); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"kid": kid, "status": "revoked"})
}

func (h *Handler) handleUploadKey(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantID")
	agentID := r.PathValue("agentID")

	agent, err := h.cfg.KeyStore.GetAgent(r.Context(), tenantID, agentID)
	if err != nil || agent == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}

	var req struct {
		PublicKeyJWK jwkutil.JWK `json:"public_key_jwk"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if req.PublicKeyJWK.KTY == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "public_key_jwk is required"})
		return
	}

	kid, err := jwkutil.Thumbprint(req.PublicKeyJWK)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid public key: " + err.Error()})
		return
	}

	now := time.Now()
	storedKey := keystore.StoredKey{
		KID:       kid,
		AgentID:   agentID,
		TenantID:  tenantID,
		PublicKey:  jwkutil.PublicJWK(req.PublicKeyJWK),
		NotBefore: now,
		ExpiresAt: now.Add(90 * 24 * time.Hour),
		Active:    true,
		CreatedAt: now,
	}
	if err := h.cfg.KeyStore.StoreKey(r.Context(), storedKey); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store key"})
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"kid":        kid,
		"agent_id":   agentID,
		"not_before":  storedKey.NotBefore,
		"expires_at": storedKey.ExpiresAt,
	})
}

// --- API Key endpoints -----------------------------------------------------

func (h *Handler) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	keys, err := h.cfg.APIKeyStore.ListAPIKeys(r.Context(), tenantID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list API keys"})
		return
	}
	if keys == nil {
		keys = []authn.APIKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (h *Handler) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}

	plaintext, key, err := authn.GenerateAPIKey(tenantID, req.Name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate key"})
		return
	}
	if err := h.cfg.APIKeyStore.CreateAPIKey(r.Context(), key); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store key"})
		return
	}

	// Return plaintext only on creation
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":        key.ID,
		"name":      key.Name,
		"plaintext": plaintext,
		"status":    key.Status,
	})
}

func (h *Handler) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("keyID")
	if err := h.cfg.APIKeyStore.RevokeAPIKey(r.Context(), keyID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke API key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": keyID, "status": "revoked"})
}

func (h *Handler) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("keyID")
	if err := h.cfg.APIKeyStore.DeleteAPIKey(r.Context(), keyID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete API key"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": keyID, "deleted": "true"})
}

// --- Helpers ---------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func generateToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateShortID() string {
	b := make([]byte, 12)
	rand.Read(b)
	h := sha256.Sum256(b)
	return fmt.Sprintf("tn_%s", base64.RawURLEncoding.EncodeToString(h[:8]))
}
