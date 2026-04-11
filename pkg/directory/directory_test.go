package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

func setupTestStore(t *testing.T) (*keystore.MemoryStore, string) {
	t.Helper()
	store := keystore.NewMemoryStore()
	ctx := context.Background()

	store.CreateAgent(ctx, keystore.Agent{
		ID:       "agent-1",
		TenantID: "tenant-1",
		Domain:   "acme-bot.com",
		Name:     "ACME Bot",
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

	return store, kid
}

func TestHandler_SubdomainRouting(t *testing.T) {
	store, kid := setupTestStore(t)
	h := NewHandler(store)

	req := httptest.NewRequest(http.MethodGet, WellKnownPath, nil)
	req.Host = "acme-bot.com"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}

	ct := w.Header().Get("Content-Type")
	if ct != ContentType {
		t.Errorf("Content-Type = %q, want %q", ct, ContentType)
	}

	var dir DirectoryResponse
	if err := json.Unmarshal(w.Body.Bytes(), &dir); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(dir.Keys) != 1 {
		t.Fatalf("keys count = %d, want 1", len(dir.Keys))
	}
	if dir.Keys[0].KID != kid {
		t.Errorf("kid = %q, want %q", dir.Keys[0].KID, kid)
	}
}

func TestHandler_PathRouting(t *testing.T) {
	store, kid := setupTestStore(t)
	h := NewHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/directories/agent-1"+WellKnownPath, nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}

	var dir DirectoryResponse
	json.Unmarshal(w.Body.Bytes(), &dir)
	if len(dir.Keys) != 1 || dir.Keys[0].KID != kid {
		t.Error("path routing returned wrong keys")
	}
}

func TestHandler_UnknownAgent(t *testing.T) {
	store := keystore.NewMemoryStore()
	h := NewHandler(store)

	req := httptest.NewRequest(http.MethodGet, WellKnownPath, nil)
	req.Host = "unknown-bot.com"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestHandler_MethodNotAllowed(t *testing.T) {
	store, _ := setupTestStore(t)
	h := NewHandler(store)

	req := httptest.NewRequest(http.MethodPost, WellKnownPath, nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

func TestHandler_CacheControlHeader(t *testing.T) {
	store, _ := setupTestStore(t)
	h := NewHandler(store)

	req := httptest.NewRequest(http.MethodGet, WellKnownPath, nil)
	req.Host = "acme-bot.com"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	cc := w.Header().Get("Cache-Control")
	if cc == "" {
		t.Error("expected Cache-Control header")
	}
}

func TestFindKeyInDirectory(t *testing.T) {
	dir := &DirectoryResponse{
		Keys: []jwkutil.JWK{
			{KID: "key-1", KTY: "OKP"},
			{KID: "key-2", KTY: "OKP"},
		},
	}

	k := FindKeyInDirectory(dir, "key-2")
	if k == nil {
		t.Fatal("expected to find key-2")
	}
	if k.KID != "key-2" {
		t.Errorf("KID = %q, want %q", k.KID, "key-2")
	}

	k2 := FindKeyInDirectory(dir, "nonexistent")
	if k2 != nil {
		t.Error("expected nil for nonexistent key")
	}
}

func TestExtractAgentIDFromPath(t *testing.T) {
	tests := []struct {
		path    string
		wantID  string
		wantOK  bool
	}{
		{"/directories/agent-1/.well-known/http-message-signatures-directory", "agent-1", true},
		{"/directories/abc-def-123/.well-known/http-message-signatures-directory", "abc-def-123", true},
		{"/.well-known/http-message-signatures-directory", "", false},
		{"/directories/agent-1/other", "", false},
		{"/other/path", "", false},
	}

	for _, tt := range tests {
		id, ok := extractAgentIDFromPath(tt.path)
		if ok != tt.wantOK || id != tt.wantID {
			t.Errorf("extractAgentIDFromPath(%q) = (%q, %v), want (%q, %v)",
				tt.path, id, ok, tt.wantID, tt.wantOK)
		}
	}
}
