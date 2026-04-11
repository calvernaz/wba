package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
		"/directories/tenant-1/agent-1"+WellKnownPath, nil)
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

func TestHandler_PathRoutingRejectsSuspendedAgent(t *testing.T) {
	store, _ := setupTestStore(t)
	if err := store.UpdateAgentStatus(context.Background(), "tenant-1", "agent-1", keystore.StatusSuspended); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(store)
	req := httptest.NewRequest(http.MethodGet, "/directories/tenant-1/agent-1"+WellKnownPath, nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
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

func TestExtractTenantAgentFromPath(t *testing.T) {
	tests := []struct {
		path       string
		wantTenant string
		wantAgent  string
		wantOK     bool
	}{
		{"/directories/tenant-1/agent-1/.well-known/http-message-signatures-directory", "tenant-1", "agent-1", true},
		{"/directories/t1/abc-def-123/.well-known/http-message-signatures-directory", "t1", "abc-def-123", true},
		{"/.well-known/http-message-signatures-directory", "", "", false},
		{"/directories/agent-1/.well-known/http-message-signatures-directory", "", "", false}, // old format — no tenant
		{"/directories/tenant-1/agent-1/other", "", "", false},
		{"/other/path", "", "", false},
		{"/directories//agent-1/.well-known/http-message-signatures-directory", "", "", false},   // empty tenant
		{"/directories/tenant-1//.well-known/http-message-signatures-directory", "", "", false},  // empty agent
	}

	for _, tt := range tests {
		tenant, agent, ok := extractTenantAgentFromPath(tt.path)
		if ok != tt.wantOK || tenant != tt.wantTenant || agent != tt.wantAgent {
			t.Errorf("extractTenantAgentFromPath(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tt.path, tenant, agent, ok, tt.wantTenant, tt.wantAgent, tt.wantOK)
		}
	}
}

func TestParseMaxAge(t *testing.T) {
	tests := []struct {
		header string
		want   time.Duration
	}{
		{"max-age=300", 300 * time.Second},
		{"public, max-age=3600", 3600 * time.Second},
		{"max-age=0", 0},
		{"", 0},
		{"no-cache", 0},
		{"no-store", 0},
		{"no-store, max-age=300", 0},
		{"no-cache, max-age=600", 0},
		{"public, No-Cache, max-age=300", 0},
		{"max-age=60, public", 60 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			got := parseMaxAge(tt.header)
			if got != tt.want {
				t.Errorf("parseMaxAge(%q) = %v, want %v", tt.header, got, tt.want)
			}
		})
	}
}

func TestFetchDirectoryWithMeta_ContentTypeValidation(t *testing.T) {
	// Server returning wrong content type
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		json.NewEncoder(w).Encode(DirectoryResponse{
			Keys: []jwkutil.JWK{{KID: "k1", KTY: "OKP"}},
		})
	}))
	defer srv.Close()

	client := NewRemoteClient()
	client.SetHTTPClient(srv.Client())
	client.SetBaseURLForTest(srv.URL)

	_, err := client.FetchDirectoryWithMeta(context.Background(), "test.com")
	if err == nil {
		t.Fatal("expected error for wrong Content-Type")
	}
	if !strings.Contains(err.Error(), "Content-Type") {
		t.Errorf("error = %q, want mention of Content-Type", err.Error())
	}
}

func TestFetchDirectoryWithMeta_CorrectContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "max-age=600")
		json.NewEncoder(w).Encode(DirectoryResponse{
			Keys: []jwkutil.JWK{{KID: "k1", KTY: "OKP"}},
		})
	}))
	defer srv.Close()

	client := NewRemoteClient()
	client.SetHTTPClient(srv.Client())
	client.SetBaseURLForTest(srv.URL)

	result, err := client.FetchDirectoryWithMeta(context.Background(), "test.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.MaxAge != 600*time.Second {
		t.Errorf("MaxAge = %v, want 600s", result.MaxAge)
	}
	if len(result.Directory.Keys) != 1 || result.Directory.Keys[0].KID != "k1" {
		t.Error("unexpected directory content")
	}
}

func TestFetchDirectory_BackwardCompat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "max-age=300")
		json.NewEncoder(w).Encode(DirectoryResponse{
			Keys: []jwkutil.JWK{{KID: "k1", KTY: "OKP"}},
		})
	}))
	defer srv.Close()

	client := NewRemoteClient()
	client.SetHTTPClient(srv.Client())
	client.SetBaseURLForTest(srv.URL)

	// FetchDirectory returns *DirectoryResponse (old signature)
	dir, err := client.FetchDirectory(context.Background(), "test.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(dir.Keys) != 1 || dir.Keys[0].KID != "k1" {
		t.Error("unexpected directory content from backward-compat FetchDirectory")
	}
}
