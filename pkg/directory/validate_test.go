package directory

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
)

// signDirectoryForKey creates a directory self-signature for a single key,
// mimicking what a compliant directory server would produce per §5.2.
var dirSigCounter int

func signDirectoryForKey(authority string, kid string, privKey ed25519.PrivateKey) (sigInput string, sig string, error error) {
	dirSigCounter++
	label := fmt.Sprintf("dirsig%d", dirSigCounter)
	now := time.Now().Unix()
	params := httpsig.SignatureParams{
		Components: []httpsig.Component{
			{ID: "@authority", Params: []httpsig.KeyValue{{Key: "req", Value: true}}},
		},
		Created:   now,
		Expires:   now + 3600,
		KeyID:     kid,
		Algorithm: httpsig.AlgEd25519,
		Tag:       httpsig.TagDirectory,
	}

	signer := httpsig.NewSigner(label, privKey, params)
	// Build a synthetic request that the directory server would have received
	synth := &http.Request{
		Method: http.MethodGet,
		Host:   authority,
		Header: http.Header{},
	}
	result, err := signer.Sign(synth)
	if err != nil {
		return "", "", err
	}

	sigVal := fmt.Sprintf("%s=:%s:", result.Label, base64.StdEncoding.EncodeToString(result.Signature))
	return result.SignatureInput, sigVal, nil
}

func TestValidateDirectorySignatures_ValidSig(t *testing.T) {
	pub, priv, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)
	pub.KID = kid
	pub.NBF = time.Now().Add(-time.Hour).Unix()
	pub.EXP = time.Now().Add(24 * time.Hour).Unix()

	authority := "agent.example.com"
	sigInput, sig, err := signDirectoryForKey(authority, kid, privKeyFromJWK(t, priv))
	if err != nil {
		t.Fatal(err)
	}

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub}},
		Signature:      sig,
		SignatureInput: sigInput,
		Authority:      authority,
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(validated.Keys) != 1 {
		t.Errorf("expected 1 validated key, got %d", len(validated.Keys))
	}
	if validated.Keys[0].KID != kid {
		t.Errorf("KID = %q, want %q", validated.Keys[0].KID, kid)
	}
}

func TestValidateDirectorySignatures_NoSignatures(t *testing.T) {
	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)
	pub.KID = kid

	result := &FetchResult{
		Directory: &DirectoryResponse{Keys: []jwkutil.JWK{pub}},
		Authority: "agent.example.com",
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(validated.Keys) != 1 {
		t.Error("no signatures present — should return all keys")
	}
}

func TestValidateDirectorySignatures_BadSignature(t *testing.T) {
	pub, _, err := jwkutil.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := jwkutil.Thumbprint(pub)
	pub.KID = kid
	pub.NBF = time.Now().Add(-time.Hour).Unix()
	pub.EXP = time.Now().Add(24 * time.Hour).Unix()

	// Sign with a DIFFERENT key — verification should fail
	_, wrongPriv, _ := jwkutil.GenerateEd25519()
	authority := "agent.example.com"
	sigInput, sig, err := signDirectoryForKey(authority, kid, privKeyFromJWK(t, wrongPriv))
	if err != nil {
		t.Fatal(err)
	}

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub}},
		Signature:      sig,
		SignatureInput: sigInput,
		Authority:      authority,
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// All sigs failed → empty directory
	if len(validated.Keys) != 0 {
		t.Errorf("expected 0 validated keys, got %d", len(validated.Keys))
	}
}

func TestValidateDirectorySignatures_PartialValid(t *testing.T) {
	// Key 1: valid signature
	pub1, priv1, _ := jwkutil.GenerateEd25519()
	kid1, _ := jwkutil.Thumbprint(pub1)
	pub1.KID = kid1
	pub1.NBF = time.Now().Add(-time.Hour).Unix()
	pub1.EXP = time.Now().Add(24 * time.Hour).Unix()

	// Key 2: signature with wrong key
	pub2, _, _ := jwkutil.GenerateEd25519()
	kid2, _ := jwkutil.Thumbprint(pub2)
	pub2.KID = kid2
	pub2.NBF = time.Now().Add(-time.Hour).Unix()
	pub2.EXP = time.Now().Add(24 * time.Hour).Unix()

	_, wrongPriv, _ := jwkutil.GenerateEd25519()

	authority := "agent.example.com"
	sigInput1, sig1, _ := signDirectoryForKey(authority, kid1, privKeyFromJWK(t, priv1))
	sigInput2, sig2, _ := signDirectoryForKey(authority, kid2, privKeyFromJWK(t, wrongPriv))

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub1, pub2}},
		Signature:      sig1 + ", " + sig2,
		SignatureInput: sigInput1 + ", " + sigInput2,
		Authority:      authority,
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(validated.Keys) != 1 {
		t.Fatalf("expected 1 validated key, got %d", len(validated.Keys))
	}
	if validated.Keys[0].KID != kid1 {
		t.Errorf("expected key %q, got %q", kid1, validated.Keys[0].KID)
	}
}

func TestValidateDirectorySignatures_WrongTag(t *testing.T) {
	// Signature has wrong tag — should be treated as "no directory sigs"
	pub, priv, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)
	pub.KID = kid
	pub.NBF = time.Now().Add(-time.Hour).Unix()
	pub.EXP = time.Now().Add(24 * time.Hour).Unix()

	authority := "agent.example.com"
	privKey := privKeyFromJWK(t, priv)

	dirSigCounter++
	label := fmt.Sprintf("dirsig%d", dirSigCounter)
	now := time.Now().Unix()
	params := httpsig.SignatureParams{
		Components: []httpsig.Component{
			{ID: "@authority", Params: []httpsig.KeyValue{{Key: "req", Value: true}}},
		},
		Created:   now,
		Expires:   now + 3600,
		KeyID:     kid,
		Algorithm: httpsig.AlgEd25519,
		Tag:       "wrong-tag",
	}
	signer := httpsig.NewSigner(label, privKey, params)
	synth := &http.Request{Method: http.MethodGet, Host: authority, Header: http.Header{}}
	signResult, _ := signer.Sign(synth)
	sigVal := fmt.Sprintf("%s=:%s:", signResult.Label, base64.StdEncoding.EncodeToString(signResult.Signature))

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub}},
		Signature:      sigVal,
		SignatureInput: signResult.SignatureInput,
		Authority:      authority,
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// No directory-tagged sigs → return all keys
	if len(validated.Keys) != 1 {
		t.Errorf("expected 1 key (graceful), got %d", len(validated.Keys))
	}
}

func TestValidateDirectorySignatures_WrongAuthority(t *testing.T) {
	pub, priv, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)
	pub.KID = kid
	pub.NBF = time.Now().Add(-time.Hour).Unix()
	pub.EXP = time.Now().Add(24 * time.Hour).Unix()

	// Sign for one authority, verify against another
	sigInput, sig, _ := signDirectoryForKey("correct.example.com", kid, privKeyFromJWK(t, priv))

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub}},
		Signature:      sig,
		SignatureInput: sigInput,
		Authority:      "wrong.example.com", // different authority
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Sig was for wrong authority, verification should fail
	if len(validated.Keys) != 0 {
		t.Errorf("expected 0 validated keys, got %d", len(validated.Keys))
	}
}

// privKeyFromJWK extracts an ed25519.PrivateKey from a JWK.
func privKeyFromJWK(t *testing.T, jwk jwkutil.JWK) ed25519.PrivateKey {
	t.Helper()
	// Decode d (private) + x (public) from base64url
	d, err := base64.RawURLEncoding.DecodeString(jwk.D)
	if err != nil {
		t.Fatalf("decode d: %v", err)
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		t.Fatalf("decode x: %v", err)
	}
	if len(d) != 32 || len(x) != 32 {
		t.Fatalf("unexpected key lengths: d=%d x=%d", len(d), len(x))
	}
	// ed25519 private key = seed(32) || public(32)
	priv := make(ed25519.PrivateKey, 64)
	copy(priv[:32], d)
	copy(priv[32:], x)
	return priv
}

// TestValidateDirectorySignatures_MultipleValidKeys verifies all keys pass
// when each has a valid self-signature.
func TestValidateDirectorySignatures_MultipleValidKeys(t *testing.T) {
	pub1, priv1, _ := jwkutil.GenerateEd25519()
	kid1, _ := jwkutil.Thumbprint(pub1)
	pub1.KID = kid1
	pub1.NBF = time.Now().Add(-time.Hour).Unix()
	pub1.EXP = time.Now().Add(24 * time.Hour).Unix()

	pub2, priv2, _ := jwkutil.GenerateEd25519()
	kid2, _ := jwkutil.Thumbprint(pub2)
	pub2.KID = kid2
	pub2.NBF = time.Now().Add(-time.Hour).Unix()
	pub2.EXP = time.Now().Add(24 * time.Hour).Unix()

	authority := "agent.example.com"
	sigInput1, sig1, _ := signDirectoryForKey(authority, kid1, privKeyFromJWK(t, priv1))
	sigInput2, sig2, _ := signDirectoryForKey(authority, kid2, privKeyFromJWK(t, priv2))

	// Combine with unique labels — check for collisions
	if strings.HasPrefix(sig1[:12], sig2[:12]) {
		t.Skip("label collision, extremely unlikely")
	}

	result := &FetchResult{
		Directory:      &DirectoryResponse{Keys: []jwkutil.JWK{pub1, pub2}},
		Signature:      sig1 + ", " + sig2,
		SignatureInput: sigInput1 + ", " + sigInput2,
		Authority:      authority,
	}

	validated, err := ValidateDirectorySignatures(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(validated.Keys) != 2 {
		t.Errorf("expected 2 validated keys, got %d", len(validated.Keys))
	}
}
