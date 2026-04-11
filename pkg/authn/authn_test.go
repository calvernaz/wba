package authn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// APIKeyAuthenticator tests
// ---------------------------------------------------------------------------

func TestAPIKeyAuth_Valid(t *testing.T) {
	store := NewMemoryAPIKeyStore()
	plaintext, key, err := GenerateAPIKey("tenant-1", "test key")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAPIKey(context.Background(), key); err != nil {
		t.Fatal(err)
	}

	auth := NewAPIKeyAuthenticator(store)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+plaintext)

	id, err := auth.Authenticate(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.TenantID != "tenant-1" {
		t.Errorf("tenant = %q, want tenant-1", id.TenantID)
	}
	if id.Method != "api_key" {
		t.Errorf("method = %q, want api_key", id.Method)
	}
	if id.KeyID != key.ID {
		t.Errorf("key ID = %q, want %q", id.KeyID, key.ID)
	}
}

func TestAPIKeyAuth_NoHeader(t *testing.T) {
	auth := NewAPIKeyAuthenticator(NewMemoryAPIKeyStore())
	r := httptest.NewRequest("GET", "/", nil)

	_, err := auth.Authenticate(r)
	if !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("expected ErrNotApplicable, got %v", err)
	}
}

func TestAPIKeyAuth_WrongPrefix(t *testing.T) {
	auth := NewAPIKeyAuthenticator(NewMemoryAPIKeyStore())
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer ghp_someGitHubToken")

	_, err := auth.Authenticate(r)
	if !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("expected ErrNotApplicable, got %v", err)
	}
}

func TestAPIKeyAuth_UnknownKey(t *testing.T) {
	auth := NewAPIKeyAuthenticator(NewMemoryAPIKeyStore())
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer wba_sk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

	_, err := auth.Authenticate(r)
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 AuthError, got %v", err)
	}
}

func TestAPIKeyAuth_Revoked(t *testing.T) {
	store := NewMemoryAPIKeyStore()
	plaintext, key, _ := GenerateAPIKey("tenant-1", "test")
	key.Status = "revoked"
	store.CreateAPIKey(context.Background(), key)

	auth := NewAPIKeyAuthenticator(store)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+plaintext)

	_, err := auth.Authenticate(r)
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %v", err)
	}
}

func TestAPIKeyAuth_Expired(t *testing.T) {
	store := NewMemoryAPIKeyStore()
	plaintext, key, _ := GenerateAPIKey("tenant-1", "test")
	key.ExpiresAt = time.Now().Add(-time.Hour)
	store.CreateAPIKey(context.Background(), key)

	auth := NewAPIKeyAuthenticator(store)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+plaintext)

	_, err := auth.Authenticate(r)
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// ChainAuthenticator tests
// ---------------------------------------------------------------------------

type alwaysNotApplicable struct{}

func (alwaysNotApplicable) Authenticate(*http.Request) (*Identity, error) {
	return nil, ErrNotApplicable
}

type alwaysSucceed struct{ id Identity }

func (a alwaysSucceed) Authenticate(*http.Request) (*Identity, error) {
	return &a.id, nil
}

type alwaysFail struct{ err error }

func (a alwaysFail) Authenticate(*http.Request) (*Identity, error) {
	return nil, a.err
}

func TestChain_FallThrough(t *testing.T) {
	chain := NewChain(
		alwaysNotApplicable{},
		alwaysSucceed{id: Identity{TenantID: "t1", Method: "second"}},
	)
	r := httptest.NewRequest("GET", "/", nil)
	id, err := chain.Authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	if id.TenantID != "t1" {
		t.Errorf("got %q, want t1", id.TenantID)
	}
}

func TestChain_StopsOnHardError(t *testing.T) {
	hardErr := ErrUnauthorized("bad creds", nil)
	chain := NewChain(
		alwaysFail{err: hardErr},
		alwaysSucceed{id: Identity{TenantID: "t1"}},
	)
	r := httptest.NewRequest("GET", "/", nil)
	_, err := chain.Authenticate(r)
	var ae *AuthError
	if !errors.As(err, &ae) {
		t.Fatalf("expected AuthError, got %v", err)
	}
}

func TestChain_AllNotApplicable(t *testing.T) {
	chain := NewChain(alwaysNotApplicable{}, alwaysNotApplicable{})
	r := httptest.NewRequest("GET", "/", nil)
	_, err := chain.Authenticate(r)
	if !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("expected ErrNotApplicable, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Middleware tests
// ---------------------------------------------------------------------------

func TestMiddleware_Authenticated(t *testing.T) {
	auth := alwaysSucceed{id: Identity{TenantID: "t1", Method: "test"}}
	var gotID *Identity
	inner := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotID = IdentityFromContext(r.Context())
	})

	handler := Middleware(auth)(inner)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if gotID == nil || gotID.TenantID != "t1" {
		t.Errorf("identity not propagated")
	}
}

func TestMiddleware_NoCredentials(t *testing.T) {
	auth := alwaysNotApplicable{}
	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not be called")
	})

	handler := Middleware(auth)(inner)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("missing WWW-Authenticate header")
	}
}

func TestMiddleware_InvalidCredentials(t *testing.T) {
	auth := alwaysFail{err: ErrUnauthorized("bad", nil)}
	handler := Middleware(auth)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not be called")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestMiddleware_InternalError(t *testing.T) {
	auth := alwaysFail{err: ErrInternal("db down", nil)}
	handler := Middleware(auth)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not be called")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// Context helpers tests
// ---------------------------------------------------------------------------

func TestContextRoundTrip(t *testing.T) {
	id := &Identity{TenantID: "t1", Method: "test", KeyID: "k1"}
	ctx := ContextWithIdentity(context.Background(), id)
	got := IdentityFromContext(ctx)
	if got == nil || got.TenantID != "t1" {
		t.Error("identity not found in context")
	}
}

func TestContextMissing(t *testing.T) {
	got := IdentityFromContext(context.Background())
	if got != nil {
		t.Error("expected nil identity")
	}
}

// ---------------------------------------------------------------------------
// Key generation tests
// ---------------------------------------------------------------------------

func TestGenerateAPIKey_Format(t *testing.T) {
	plaintext, key, err := GenerateAPIKey("t1", "my key")
	if err != nil {
		t.Fatal(err)
	}
	if key.TenantID != "t1" {
		t.Errorf("tenant = %q", key.TenantID)
	}
	if key.Name != "my key" {
		t.Errorf("name = %q", key.Name)
	}
	if key.Status != "active" {
		t.Errorf("status = %q", key.Status)
	}
	if key.KeyHash == "" {
		t.Error("empty hash")
	}
	if key.KeyHash != HashKey(plaintext) {
		t.Error("hash mismatch")
	}
	if len(plaintext) < len(APIKeyPrefix)+20 {
		t.Errorf("key too short: %q", plaintext)
	}
}

func TestGenerateAPIKey_Unique(t *testing.T) {
	p1, _, _ := GenerateAPIKey("t1", "a")
	p2, _, _ := GenerateAPIKey("t1", "b")
	if p1 == p2 {
		t.Error("keys should be unique")
	}
}
