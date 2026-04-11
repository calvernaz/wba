package gateway

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/nonce"
	"github.com/calvernaz/wba/pkg/resolver"
)

// mockResolver returns a pre-configured key for testing.
type mockResolver struct {
	pubKey   ed25519.PublicKey
	identity *resolver.AgentIdentity
	err      error
}

func (m *mockResolver) Resolve(_ context.Context, _ string, _ string) (ed25519.PublicKey, *resolver.AgentIdentity, error) {
	return m.pubKey, m.identity, m.err
}

func signTestRequest(t *testing.T, req *http.Request, privKey ed25519.PrivateKey, kid string) {
	t.Helper()
	// Set Signature-Agent BEFORE signing (it's a signed component)
	req.Header.Set("Signature-Agent", `sig1="https://acme-bot.com"`)

	signer := httpsig.NewSigner("sig1", privKey, httpsig.SignatureParams{
		KeyID:      kid,
		Algorithm:  "ed25519",
		Tag:        "web-bot-auth",
		Components: httpsig.WBAComponents("sig1"),
		Created:    time.Now().Unix(),
		Expires:    time.Now().Add(time.Hour).Unix(),
		Nonce:      "test-nonce-123",
	})
	if err := signer.ApplyToRequest(req); err != nil {
		t.Fatalf("Sign: %v", err)
	}
}

func TestMiddleware_ValidSignature(t *testing.T) {
	pub, priv, _ := jwkutil.GenerateEd25519()
	rawPub, _ := jwkutil.PublicKeyFromJWK(pub)
	edPub := rawPub.(ed25519.PublicKey)
	kid, _ := jwkutil.Thumbprint(pub)
	privKey, _ := jwkutil.PrivateKeyFromJWK(priv)
	edPriv := privKey.(ed25519.PrivateKey)

	mock := &mockResolver{
		pubKey: edPub,
		identity: &resolver.AgentIdentity{
			AgentID: "agent-1",
			Domain:  "acme-bot.com",
			KID:     kid,
			Mode:    "local",
		},
	}

	var capturedHeaders http.Header
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})

	mw := Middleware(Config{
		Resolver:    mock,
		NoncePolicy: nonce.NonePolicy{},
		RequireWBA:  true,
	})

	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/data", nil)
	signTestRequest(t, req, edPriv, kid)

	w := httptest.NewRecorder()
	mw(backend).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}

	if got := capturedHeaders.Get(HeaderAgentDomain); got != "acme-bot.com" {
		t.Errorf("X-Agent-Domain = %q, want %q", got, "acme-bot.com")
	}
	if got := capturedHeaders.Get(HeaderAgentID); got != "agent-1" {
		t.Errorf("X-Agent-ID = %q, want %q", got, "agent-1")
	}
	if got := capturedHeaders.Get(HeaderVerificationMode); got != "local" {
		t.Errorf("X-Agent-Verification-Mode = %q, want %q", got, "local")
	}
}

func TestMiddleware_MissingSignatureRequired(t *testing.T) {
	mw := Middleware(Config{
		Resolver:   &mockResolver{},
		RequireWBA: true,
	})

	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/data", nil)
	w := httptest.NewRecorder()

	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("backend should not be called")
	})).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestMiddleware_MissingSignatureOptional(t *testing.T) {
	var called bool
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	mw := Middleware(Config{
		Resolver:   &mockResolver{},
		RequireWBA: false,
	})

	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/data", nil)
	w := httptest.NewRecorder()

	mw(backend).ServeHTTP(w, req)

	if !called {
		t.Error("backend should be called when WBA is optional")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestFindWBASignature(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantLbl string
		wantKID string
		wantErr bool
	}{
		{
			name:    "single WBA sig",
			input:   `sig1=("@authority" "signature-agent";key="sig1");created=1234;keyid="abc123";tag="web-bot-auth"`,
			wantLbl: "sig1",
			wantKID: "abc123",
		},
		{
			name:    "multiple sigs, WBA is second",
			input:   `other=("@method");tag="other", sig1=("@authority");keyid="mykey";tag="web-bot-auth"`,
			wantLbl: "sig1",
			wantKID: "mykey",
		},
		{
			name:    "no WBA sig",
			input:   `sig1=("@authority");tag="not-wba"`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			label, info, err := findWBASignature(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if label != tt.wantLbl {
				t.Errorf("label = %q, want %q", label, tt.wantLbl)
			}
			if info.KeyID != tt.wantKID {
				t.Errorf("KeyID = %q, want %q", info.KeyID, tt.wantKID)
			}
		})
	}
}

func TestExtractSignatureAgent(t *testing.T) {
	tests := []struct {
		header string
		label  string
		want   string
	}{
		{`sig1="https://acme-bot.com"`, "sig1", "acme-bot.com"},
		{`sig1="https://bot.example.com/path"`, "sig1", "bot.example.com"},
		{`other="https://other.com", sig1="https://mine.com"`, "sig1", "mine.com"},
		{"", "sig1", ""},
	}

	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tt.header != "" {
			req.Header.Set("Signature-Agent", tt.header)
		}
		got := extractSignatureAgent(req, tt.label)
		if got != tt.want {
			t.Errorf("extractSignatureAgent(%q, %q) = %q, want %q", tt.header, tt.label, got, tt.want)
		}
	}
}

func TestSplitSignatureInputs(t *testing.T) {
	input := `sig1=("@method" "content-type");created=1;keyid="a", sig2=("@authority");keyid="b"`
	entries := splitSignatureInputs(input)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
}
