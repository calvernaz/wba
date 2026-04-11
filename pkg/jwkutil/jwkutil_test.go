package jwkutil

import (
	"crypto/ed25519"
	"testing"
)

func TestGenerateEd25519(t *testing.T) {
	pub, priv, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	if pub.KTY != "OKP" || pub.CRV != "Ed25519" {
		t.Errorf("unexpected key type: %s/%s", pub.KTY, pub.CRV)
	}
	if pub.KID == "" {
		t.Error("missing kid")
	}
	if pub.D != "" {
		t.Error("public JWK should not contain private material")
	}
	if priv.D == "" {
		t.Error("private JWK should contain d")
	}
	if pub.KID != priv.KID {
		t.Error("kid mismatch between public and private")
	}
}

func TestThumbprint(t *testing.T) {
	// Test vector from RFC 8037 Appendix A.3
	// Key: {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	key := JWK{
		KTY: "OKP",
		CRV: "Ed25519",
		X:   "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
	}
	tp, err := Thumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	// Expected thumbprint from RFC 8037 A.3:
	// kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
	expected := "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	if tp != expected {
		t.Errorf("thumbprint = %q, want %q", tp, expected)
	}
}

func TestPublicKeyFromJWK(t *testing.T) {
	_, priv, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	privKey, err := PrivateKeyFromJWK(priv)
	if err != nil {
		t.Fatal(err)
	}
	edPriv, ok := privKey.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("expected ed25519.PrivateKey")
	}

	pub := PublicJWK(priv)
	pubKey, err := PublicKeyFromJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	edPub, ok := pubKey.(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected ed25519.PublicKey")
	}

	// Sign and verify
	msg := []byte("test message")
	sig := ed25519.Sign(edPriv, msg)
	if !ed25519.Verify(edPub, msg, sig) {
		t.Error("signature verification failed")
	}
}

func TestPublicJWKStripsPrivate(t *testing.T) {
	_, priv, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub := PublicJWK(priv)
	if pub.D != "" {
		t.Error("PublicJWK should strip D")
	}
	if pub.X == "" {
		t.Error("PublicJWK should preserve X")
	}
}

func TestEd25519RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	privJWK, err := Ed25519PrivateToJWK(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK, err := Ed25519PublicToJWK(pub)
	if err != nil {
		t.Fatal(err)
	}

	if privJWK.KID != pubJWK.KID {
		t.Error("kid mismatch")
	}

	// Recover keys and verify signing
	recoveredPriv, err := PrivateKeyFromJWK(privJWK)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("round trip test")
	sig := ed25519.Sign(recoveredPriv.(ed25519.PrivateKey), msg)

	recoveredPub, err := PublicKeyFromJWK(pubJWK)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(recoveredPub.(ed25519.PublicKey), msg, sig) {
		t.Error("round-trip verification failed")
	}
}
