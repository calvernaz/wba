package httpsig

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

func TestSignAndVerify(t *testing.T) {
	_, privJWK, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	privKey, err := jwkutil.PrivateKeyFromJWK(privJWK)
	if err != nil {
		t.Fatal(err)
	}

	pubJWK := jwkutil.PublicJWK(privJWK)
	pubKey, err := jwkutil.PublicKeyFromJWK(pubJWK)
	if err != nil {
		t.Fatal(err)
	}

	// Create a request
	req, _ := http.NewRequest("GET", "https://example.com/api/data", nil)
	req.Header.Set("Signature-Agent", `sig1="https://my-bot.example.com"`)

	// Sign
	params, err := WBAParams(pubJWK.KID, "sig1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	signer := NewSigner("sig1", privKey, params)
	err = signer.ApplyToRequest(req)
	if err != nil {
		t.Fatalf("ApplyToRequest: %v", err)
	}

	// Verify request has the headers
	if req.Header.Get("Signature-Input") == "" {
		t.Error("missing Signature-Input header")
	}
	if req.Header.Get("Signature") == "" {
		t.Error("missing Signature header")
	}

	// Verify
	verifier := NewVerifier()
	paramsList, sigs, err := verifier.ExtractSignatures(req)
	if err != nil {
		t.Fatalf("ExtractSignatures: %v", err)
	}
	if len(paramsList) != 1 {
		t.Fatalf("expected 1 signature, got %d", len(paramsList))
	}

	vp := paramsList[0]
	if vp.Label != "sig1" {
		t.Errorf("label = %q, want sig1", vp.Label)
	}
	if vp.Tag != TagWebBotAuth {
		t.Errorf("tag = %q, want %q", vp.Tag, TagWebBotAuth)
	}
	if vp.KeyID != pubJWK.KID {
		t.Errorf("keyid = %q, want %q", vp.KeyID, pubJWK.KID)
	}
	if vp.Algorithm != AlgEd25519 {
		t.Errorf("alg = %q, want %q", vp.Algorithm, AlgEd25519)
	}

	sigBytes, ok := sigs["sig1"]
	if !ok {
		t.Fatal("missing sig1 in signature map")
	}

	err = verifier.Verify(req, vp, sigBytes, pubKey)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
}

func TestVerifyTamperedRequestFails(t *testing.T) {
	_, privJWK, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	privKey, err := jwkutil.PrivateKeyFromJWK(privJWK)
	if err != nil {
		t.Fatal(err)
	}

	pubJWK := jwkutil.PublicJWK(privJWK)
	pubKey, err := jwkutil.PublicKeyFromJWK(pubJWK)
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest("GET", "https://example.com/api/data", nil)
	req.Header.Set("Signature-Agent", `sig1="https://my-bot.example.com"`)

	params, _ := WBAParams(pubJWK.KID, "sig1", time.Hour)
	signer := NewSigner("sig1", privKey, params)
	_ = signer.ApplyToRequest(req)

	// Tamper: change the host (which is signed as @authority)
	req.Host = "evil.com"

	verifier := NewVerifier()
	paramsList, sigs, _ := verifier.ExtractSignatures(req)
	err = verifier.Verify(req, paramsList[0], sigs["sig1"], pubKey)
	if err == nil {
		t.Error("expected verification to fail after tampering @authority")
	}
}

func TestVerifyWrongKeyFails(t *testing.T) {
	_, privJWK, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	privKey, _ := jwkutil.PrivateKeyFromJWK(privJWK)

	// Different key for verification
	otherPub, _, _ := jwkutil.GenerateEd25519()
	otherPubKey, _ := jwkutil.PublicKeyFromJWK(otherPub)

	req, _ := http.NewRequest("GET", "https://example.com/api", nil)
	req.Header.Set("Signature-Agent", `sig1="https://bot.com"`)

	params, _ := WBAParams(privJWK.KID, "sig1", time.Hour)
	signer := NewSigner("sig1", privKey, params)
	_ = signer.ApplyToRequest(req)

	verifier := NewVerifier()
	paramsList, sigs, _ := verifier.ExtractSignatures(req)
	err = verifier.Verify(req, paramsList[0], sigs["sig1"], otherPubKey)
	if err == nil {
		t.Error("expected verification to fail with wrong key")
	}
}

func TestSignatureBase(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com/path", nil)
	req.Header.Set("Signature-Agent", `sig1="https://bot.example.com"`)

	params := SignatureParams{
		Components: []Component{
			{ID: "@authority"},
			{ID: "signature-agent", Params: []KeyValue{{Key: "key", Value: "sig1"}}},
		},
		Created:   1735689600,
		Expires:   1735693200,
		KeyID:     "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
		Algorithm: AlgEd25519,
		Nonce:     "3q2+7oBVKDJKNGHs1A9pYQ==",
		Tag:       TagWebBotAuth,
	}

	base, err := BuildSignatureBase(req, params)
	if err != nil {
		t.Fatal(err)
	}

	// Verify the base contains expected lines
	lines := splitLines(base)
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d:\n%s", len(lines), base)
	}
	if lines[0] != `"@authority": example.com` {
		t.Errorf("line 0 = %q", lines[0])
	}
	if lines[1] != `"signature-agent";key="sig1": https://bot.example.com` {
		t.Errorf("line 1 = %q", lines[1])
	}
	if !contains(lines[2], `"@signature-params": ("@authority" "signature-agent";key="sig1")`) {
		t.Errorf("line 2 = %q", lines[2])
	}
	if !contains(lines[2], `tag="web-bot-auth"`) {
		t.Errorf("line 2 missing tag: %q", lines[2])
	}
}

func TestExpiredSignatureFails(t *testing.T) {
	_, privJWK, _ := jwkutil.GenerateEd25519()
	privKey, _ := jwkutil.PrivateKeyFromJWK(privJWK)
	pubJWK := jwkutil.PublicJWK(privJWK)
	pubKey, _ := jwkutil.PublicKeyFromJWK(pubJWK)

	req, _ := http.NewRequest("GET", "https://example.com/api", nil)
	req.Header.Set("Signature-Agent", `sig1="https://bot.com"`)

	// Create an already-expired signature
	params := SignatureParams{
		Components: WBAComponents("sig1"),
		Created:    time.Now().Unix() - 7200,
		Expires:    time.Now().Unix() - 3600, // expired 1 hour ago
		KeyID:      pubJWK.KID,
		Algorithm:  AlgEd25519,
		Nonce:      "testnonce",
		Tag:        TagWebBotAuth,
	}

	signer := NewSigner("sig1", privKey, params)
	_ = signer.ApplyToRequest(req)

	verifier := NewVerifier()
	paramsList, sigs, _ := verifier.ExtractSignatures(req)
	err := verifier.Verify(req, paramsList[0], sigs["sig1"], pubKey)
	if err == nil {
		t.Error("expected verification to fail for expired signature")
	}
}

func TestMultipleSignatures(t *testing.T) {
	// Two different agents signing the same request
	_, priv1, _ := jwkutil.GenerateEd25519()
	_, priv2, _ := jwkutil.GenerateEd25519()
	privKey1, _ := jwkutil.PrivateKeyFromJWK(priv1)
	privKey2, _ := jwkutil.PrivateKeyFromJWK(priv2)
	pub1 := jwkutil.PublicJWK(priv1)
	pub2 := jwkutil.PublicJWK(priv2)
	pubKey1, _ := jwkutil.PublicKeyFromJWK(pub1)
	pubKey2, _ := jwkutil.PublicKeyFromJWK(pub2)

	req, _ := http.NewRequest("GET", "https://example.com/api", nil)
	req.Header.Set("Signature-Agent", `agent1="https://bot1.com", agent2="https://bot2.com"`)

	params1 := SignatureParams{
		Components: []Component{
			{ID: "@authority"},
			{ID: "signature-agent", Params: []KeyValue{{Key: "key", Value: "agent1"}}},
		},
		Created:   time.Now().Unix(),
		Expires:   time.Now().Unix() + 3600,
		KeyID:     pub1.KID,
		Algorithm: AlgEd25519,
		Nonce:     "nonce1",
		Tag:       TagWebBotAuth,
	}
	params2 := SignatureParams{
		Components: []Component{
			{ID: "@authority"},
			{ID: "signature-agent", Params: []KeyValue{{Key: "key", Value: "agent2"}}},
		},
		Created:   time.Now().Unix(),
		Expires:   time.Now().Unix() + 3600,
		KeyID:     pub2.KID,
		Algorithm: AlgEd25519,
		Nonce:     "nonce2",
		Tag:       TagWebBotAuth,
	}

	signer1 := NewSigner("agent1", privKey1, params1)
	signer2 := NewSigner("agent2", privKey2, params2)

	_ = signer1.ApplyToRequest(req)
	_ = signer2.ApplyToRequest(req)

	verifier := NewVerifier()
	paramsList, sigs, err := verifier.ExtractSignatures(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(paramsList) != 2 {
		t.Fatalf("expected 2 signatures, got %d", len(paramsList))
	}

	// Verify each with correct key
	if err := verifier.Verify(req, paramsList[0], sigs["agent1"], pubKey1); err != nil {
		t.Errorf("agent1 verification failed: %v", err)
	}
	if err := verifier.Verify(req, paramsList[1], sigs["agent2"], pubKey2); err != nil {
		t.Errorf("agent2 verification failed: %v", err)
	}

	// Cross-verify should fail
	if err := verifier.Verify(req, paramsList[0], sigs["agent1"], pubKey2); err == nil {
		t.Error("cross-verification should fail")
	}
}

func TestDeterministicSignature(t *testing.T) {
	// Ed25519 signatures are deterministic
	_, privJWK, _ := jwkutil.GenerateEd25519()
	privKey, _ := jwkutil.PrivateKeyFromJWK(privJWK)
	edKey := privKey.(ed25519.PrivateKey)

	msg := []byte("test message")
	sig1 := ed25519.Sign(edKey, msg)
	sig2 := ed25519.Sign(edKey, msg)

	if string(sig1) != string(sig2) {
		t.Error("Ed25519 signatures should be deterministic")
	}
}

// helpers

func splitLines(s string) []string {
	return split(s, "\n")
}

func split(s, sep string) []string {
	var parts []string
	for {
		idx := indexOf(s, sep)
		if idx == -1 {
			parts = append(parts, s)
			break
		}
		parts = append(parts, s[:idx])
		s = s[idx+len(sep):]
	}
	return parts
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func contains(s, sub string) bool {
	return indexOf(s, sub) >= 0
}
