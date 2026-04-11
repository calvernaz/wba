// Package keysource defines the interface for external key sources
// (AWS Secrets Manager, HashiCorp Vault, file-based, etc.) and provides
// a Syncer that periodically pulls keys into the keystore.Store.
package keysource

import (
	"context"
	"fmt"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

// KeyEntry represents a key pulled from an external source.
type KeyEntry struct {
	AgentID   string      // agent identifier (unique within tenant)
	Domain    string      // agent domain (e.g. "acme-bot.com")
	TenantID  string      // owning tenant
	AgentName string      // human-readable agent name
	PublicKey jwkutil.JWK // the JWK public key
	NotBefore time.Time
	ExpiresAt time.Time
}

// KeySource pulls keys from an external system.
type KeySource interface {
	// Name returns a human-readable identifier for this source (used in logging and provenance).
	Name() string

	// FetchKeys returns all current key entries from this source.
	// The returned set is authoritative: it represents the full current state.
	// Missing keys from a previous fetch may eventually be revoked.
	FetchKeys(ctx context.Context) ([]KeyEntry, error)
}

// SanitizeKey validates and normalizes a JWK from an external source.
// It strips private key material, validates key type support, and computes
// the JWK Thumbprint as the KID. Returns the sanitized key and its KID.
func SanitizeKey(key jwkutil.JWK) (jwkutil.JWK, string, error) {
	// Strip private key material
	key.D = ""

	// Validate key type
	switch key.KTY {
	case "OKP":
		if key.CRV != "Ed25519" {
			return jwkutil.JWK{}, "", fmt.Errorf("keysource: unsupported OKP curve %q (only Ed25519)", key.CRV)
		}
		if key.X == "" {
			return jwkutil.JWK{}, "", fmt.Errorf("keysource: OKP key missing X parameter")
		}
	default:
		return jwkutil.JWK{}, "", fmt.Errorf("keysource: unsupported key type %q (only OKP/Ed25519)", key.KTY)
	}

	// Compute thumbprint
	kid, err := jwkutil.Thumbprint(key)
	if err != nil {
		return jwkutil.JWK{}, "", fmt.Errorf("keysource: compute thumbprint: %w", err)
	}

	key.KID = kid
	key.Use = "sig"

	return key, kid, nil
}
