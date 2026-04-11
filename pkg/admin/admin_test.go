package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/keystore"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	return NewHandler(Config{
		KeyStore:    keystore.NewMemoryStore(),
		APIKeyStore: authn.NewMemoryAPIKeyStore(),
		TenantStore: NewMemoryTenantStore(),
		AdminUser:   "admin",
		AdminPass:   "secret",
	})
}

func login(t *testing.T, h *Handler) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret"})
	req := httptest.NewRequest("POST", "/admin/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	return resp["token"]
}

func authedReq(method, path string, body any, token string) *http.Request {
	var buf *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		buf = bytes.NewReader(b)
	} else {
		buf = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestLogin_Success(t *testing.T) {
	h := newTestHandler(t)
	token := login(t, h)
	if token == "" {
		t.Fatal("expected non-empty token")
	}
}

func TestLogin_BadCredentials(t *testing.T) {
	h := newTestHandler(t)
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
	req := httptest.NewRequest("POST", "/admin/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestProtectedRoute_NoAuth(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest("GET", "/admin/v1/stats", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestTenantCRUD(t *testing.T) {
	h := newTestHandler(t)
	token := login(t, h)

	// Create
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("POST", "/admin/v1/tenants", map[string]string{"name": "Acme Corp"}, token))
	if w.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var created Tenant
	json.Unmarshal(w.Body.Bytes(), &created)
	if created.Name != "Acme Corp" || created.Status != "active" {
		t.Fatalf("unexpected tenant: %+v", created)
	}

	// Get
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("GET", "/admin/v1/tenants/"+created.ID, nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("get: expected 200, got %d", w.Code)
	}

	// List
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("GET", "/admin/v1/tenants", nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("list: expected 200, got %d", w.Code)
	}
	var listResp struct {
		Tenants []Tenant `json:"tenants"`
		Total   int      `json:"total"`
	}
	json.Unmarshal(w.Body.Bytes(), &listResp)
	if listResp.Total != 1 {
		t.Fatalf("expected 1 tenant, got %d", listResp.Total)
	}

	// Update (suspend)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("PATCH", "/admin/v1/tenants/"+created.ID, map[string]string{"status": "suspended"}, token))
	if w.Code != http.StatusOK {
		t.Fatalf("update: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var updated Tenant
	json.Unmarshal(w.Body.Bytes(), &updated)
	if updated.Status != "suspended" {
		t.Fatalf("expected suspended, got %s", updated.Status)
	}
}

func TestAPIKeyCRUDAndRevoke(t *testing.T) {
	h := newTestHandler(t)
	token := login(t, h)

	// Create tenant first
	h.cfg.TenantStore.CreateTenant(Tenant{ID: "t1", Name: "Test", Status: "active"})

	// Create API key
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("POST", "/admin/v1/tenants/t1/api-keys", map[string]string{"name": "prod-key"}, token))
	if w.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var keyResp map[string]any
	json.Unmarshal(w.Body.Bytes(), &keyResp)
	if keyResp["plaintext"] == nil || keyResp["plaintext"].(string) == "" {
		t.Fatal("expected plaintext key in response")
	}

	// List
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("GET", "/admin/v1/tenants/t1/api-keys", nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("list: expected 200, got %d", w.Code)
	}

	// Revoke
	keyID := keyResp["id"].(string)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("PATCH", "/admin/v1/tenants/t1/api-keys/"+keyID+"/revoke", nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Delete
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("DELETE", "/admin/v1/tenants/t1/api-keys/"+keyID, nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("delete: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify deleted — list should be empty
	w = httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("GET", "/admin/v1/tenants/t1/api-keys", nil, token))
	var listResp map[string]any
	json.Unmarshal(w.Body.Bytes(), &listResp)
	keys := listResp["api_keys"].([]any)
	if len(keys) != 0 {
		t.Fatalf("expected 0 keys after delete, got %d", len(keys))
	}
}

func TestStats(t *testing.T) {
	h := newTestHandler(t)
	token := login(t, h)

	h.cfg.TenantStore.CreateTenant(Tenant{ID: "t1", Name: "Test", Status: "active"})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, authedReq("GET", "/admin/v1/stats", nil, token))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var stats map[string]any
	json.Unmarshal(w.Body.Bytes(), &stats)
	if stats["tenants"] == nil || stats["agents"] == nil {
		t.Fatal("expected tenants and agents in stats")
	}
}
