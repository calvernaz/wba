// Package jwkutil provides JWK (JSON Web Key) utilities for Web Bot Auth,
// including key generation, JWK thumbprint computation, and PEM↔JWK conversion.
package jwkutil

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
)

// JWK represents a JSON Web Key (subset for Ed25519 OKP keys).
type JWK struct {
	KTY string `json:"kty"`
	CRV string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`   // public key (base64url, Ed25519)
	D   string `json:"d,omitempty"`   // private key (base64url, Ed25519) — never in directories
	KID string `json:"kid,omitempty"` // JWK Thumbprint
	Use string `json:"use,omitempty"` // "sig"
	ALG string `json:"alg,omitempty"` // "ed25519"
	NBF int64  `json:"nbf,omitempty"` // not-before (unix timestamp)
	EXP int64  `json:"exp,omitempty"` // expiry (unix timestamp)
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// GenerateEd25519 generates a new Ed25519 key pair and returns both public and private JWKs.
func GenerateEd25519() (pub JWK, priv JWK, err error) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return JWK{}, JWK{}, fmt.Errorf("jwkutil: generate ed25519: %w", err)
	}

	x := base64.RawURLEncoding.EncodeToString(publicKey)
	d := base64.RawURLEncoding.EncodeToString(privateKey.Seed())

	pub = JWK{
		KTY: "OKP",
		CRV: "Ed25519",
		X:   x,
		Use: "sig",
	}

	priv = JWK{
		KTY: "OKP",
		CRV: "Ed25519",
		X:   x,
		D:   d,
		Use: "sig",
	}

	kid, err := Thumbprint(pub)
	if err != nil {
		return JWK{}, JWK{}, err
	}
	pub.KID = kid
	priv.KID = kid

	return pub, priv, nil
}

// Thumbprint computes the JWK Thumbprint (RFC 7638) using SHA-256.
// For OKP/Ed25519 keys, the canonical form includes {"crv","kty","x"} per RFC 8037 Appendix A.3.
func Thumbprint(key JWK) (string, error) {
	canonical, err := canonicalJSON(key)
	if err != nil {
		return "", fmt.Errorf("jwkutil: thumbprint: %w", err)
	}
	hash := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}

// canonicalJSON produces the canonical JSON representation for thumbprint computation.
func canonicalJSON(key JWK) ([]byte, error) {
	var requiredFields []string

	switch key.KTY {
	case "OKP":
		requiredFields = []string{"crv", "kty", "x"}
	case "RSA":
		requiredFields = []string{"e", "kty", "n"}
	case "EC":
		requiredFields = []string{"crv", "kty", "x", "y"}
	default:
		return nil, fmt.Errorf("unsupported key type: %s", key.KTY)
	}

	// Build ordered map
	raw := make(map[string]string)
	raw["kty"] = key.KTY
	if key.CRV != "" {
		raw["crv"] = key.CRV
	}
	if key.X != "" {
		raw["x"] = key.X
	}

	sort.Strings(requiredFields)
	var b []byte
	b = append(b, '{')
	for i, field := range requiredFields {
		if i > 0 {
			b = append(b, ',')
		}
		val, ok := raw[field]
		if !ok {
			return nil, fmt.Errorf("missing required field %q for thumbprint", field)
		}
		fieldJSON, _ := json.Marshal(field)
		valJSON, _ := json.Marshal(val)
		b = append(b, fieldJSON...)
		b = append(b, ':')
		b = append(b, valJSON...)
	}
	b = append(b, '}')
	return b, nil
}

// PublicKeyFromJWK extracts the crypto.PublicKey from a JWK.
func PublicKeyFromJWK(key JWK) (crypto.PublicKey, error) {
	switch key.KTY {
	case "OKP":
		if key.CRV != "Ed25519" {
			return nil, fmt.Errorf("jwkutil: unsupported OKP curve: %s", key.CRV)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil {
			return nil, fmt.Errorf("jwkutil: decode x: %w", err)
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("jwkutil: invalid Ed25519 public key length: %d", len(xBytes))
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("jwkutil: unsupported key type: %s", key.KTY)
	}
}

// PrivateKeyFromJWK extracts the crypto.PrivateKey from a JWK containing private material.
func PrivateKeyFromJWK(key JWK) (crypto.PrivateKey, error) {
	switch key.KTY {
	case "OKP":
		if key.CRV != "Ed25519" {
			return nil, fmt.Errorf("jwkutil: unsupported OKP curve: %s", key.CRV)
		}
		if key.D == "" {
			return nil, errors.New("jwkutil: no private key material (d)")
		}
		seed, err := base64.RawURLEncoding.DecodeString(key.D)
		if err != nil {
			return nil, fmt.Errorf("jwkutil: decode d: %w", err)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	default:
		return nil, fmt.Errorf("jwkutil: unsupported key type: %s", key.KTY)
	}
}

// PublicJWK strips private material from a JWK.
func PublicJWK(key JWK) JWK {
	return JWK{
		KTY: key.KTY,
		CRV: key.CRV,
		X:   key.X,
		KID: key.KID,
		Use: key.Use,
		ALG: key.ALG,
		NBF: key.NBF,
		EXP: key.EXP,
	}
}

// PEMToEd25519Private parses a PEM-encoded Ed25519 private key.
func PEMToEd25519Private(pemData []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("jwkutil: no PEM block found")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("jwkutil: parse private key: %w", err)
	}
	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("jwkutil: not an Ed25519 private key")
	}
	return edKey, nil
}

// Ed25519PrivateToJWK converts an Ed25519 private key to a JWK.
func Ed25519PrivateToJWK(key ed25519.PrivateKey) (JWK, error) {
	pub := key.Public().(ed25519.PublicKey)
	jwk := JWK{
		KTY: "OKP",
		CRV: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
		D:   base64.RawURLEncoding.EncodeToString(key.Seed()),
		Use: "sig",
	}
	kid, err := Thumbprint(PublicJWK(jwk))
	if err != nil {
		return JWK{}, err
	}
	jwk.KID = kid
	return jwk, nil
}

// Ed25519PublicToJWK converts an Ed25519 public key to a JWK.
func Ed25519PublicToJWK(key ed25519.PublicKey) (JWK, error) {
	jwk := JWK{
		KTY: "OKP",
		CRV: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(key),
		Use: "sig",
	}
	kid, err := Thumbprint(jwk)
	if err != nil {
		return JWK{}, err
	}
	jwk.KID = kid
	return jwk, nil
}
