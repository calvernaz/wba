package directory

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/url"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
)

// ValidateDirectorySignatures validates directory self-signatures per §5.2.
//
// Per the spec, directory responses SHOULD include one HTTP Message Signature
// per key, using tag="http-message-signatures-directory". This function:
//   - Parses Signature / Signature-Input headers from the fetch result
//   - Filters for signatures with the directory tag
//   - Verifies each signature against the corresponding key in the directory
//   - Returns only keys with valid self-signatures
//
// If no signatures are present in the response, all keys are returned
// (graceful degradation — the spec uses SHOULD, not MUST).
func ValidateDirectorySignatures(result *FetchResult) (*DirectoryResponse, error) {
	if result.Signature == "" || result.SignatureInput == "" {
		// No signatures present — return all keys (graceful)
		return result.Directory, nil
	}

	// Build a synthetic request carrying the signature headers so we can
	// reuse the existing httpsig parsing/verification machinery.
	// The §5.2 signatures cover "@authority";req — the authority from the
	// original request used to fetch the directory.
	synth := &http.Request{
		Method: http.MethodGet,
		Host:   result.Authority,
		URL:    &url.URL{Scheme: "https", Host: result.Authority, Path: WellKnownPath},
		Header: http.Header{
			"Signature":       {result.Signature},
			"Signature-Input": {result.SignatureInput},
		},
	}

	verifier := httpsig.NewVerifier()
	paramsList, sigValues, err := verifier.ExtractSignatures(synth)
	if err != nil {
		return nil, fmt.Errorf("directory: parse signatures: %w", err)
	}

	// Index directory keys by KID for O(1) lookup
	keyByKID := make(map[string]*jwkutil.JWK, len(result.Directory.Keys))
	for i := range result.Directory.Keys {
		k := &result.Directory.Keys[i]
		keyByKID[k.KID] = k
	}

	// Track which KIDs have a valid directory self-signature
	validKIDs := make(map[string]bool)

	for _, params := range paramsList {
		// Only process directory tag signatures
		if params.Tag != httpsig.TagDirectory {
			continue
		}

		sigBytes, ok := sigValues[params.Label]
		if !ok || len(sigBytes) == 0 {
			continue
		}

		// Find matching key in directory
		jwk, ok := keyByKID[params.KeyID]
		if !ok {
			continue // key not in directory, skip
		}

		// Extract public key
		pub, err := jwkutil.PublicKeyFromJWK(*jwk)
		if err != nil {
			continue
		}
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			continue
		}

		// Verify the signature
		if err := verifier.Verify(synth, params, sigBytes, edPub); err != nil {
			continue // invalid signature, skip this key
		}

		validKIDs[params.KeyID] = true
	}

	// If no directory-tagged signatures were found at all, return everything (graceful)
	if len(validKIDs) == 0 {
		// Check if there were any directory-tagged sigs attempted
		hasDirectorySigs := false
		for _, p := range paramsList {
			if p.Tag == httpsig.TagDirectory {
				hasDirectorySigs = true
				break
			}
		}
		if !hasDirectorySigs {
			return result.Directory, nil
		}
		// All directory sigs failed — return empty
		return &DirectoryResponse{Keys: nil}, nil
	}

	// Return only keys with valid self-signatures
	validated := &DirectoryResponse{}
	for _, k := range result.Directory.Keys {
		if validKIDs[k.KID] {
			validated.Keys = append(validated.Keys, k)
		}
	}

	return validated, nil
}
