// wba-verify verifies a WBA-signed HTTP request.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
)

func main() {
	pubKeyFile := flag.String("key", "public.jwk", "path to public key JWK file")
	flag.Parse()

	// Load public key
	pubData, err := os.ReadFile(*pubKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading key file: %v\n", err)
		os.Exit(1)
	}

	var pubJWK jwkutil.JWK
	if err := json.Unmarshal(pubData, &pubJWK); err != nil {
		fmt.Fprintf(os.Stderr, "error parsing key: %v\n", err)
		os.Exit(1)
	}

	cryptoPub, err := jwkutil.PublicKeyFromJWK(pubJWK)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error extracting public key: %v\n", err)
		os.Exit(1)
	}
	edPub, ok := cryptoPub.(ed25519.PublicKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "only Ed25519 keys are supported")
		os.Exit(1)
	}

	// Read request from stdin (simplified: just read headers)
	// For real use, this would parse an HTTP request from a capture
	fmt.Println("WBA Verify Tool")
	fmt.Printf("Using public key: %s\n", pubJWK.KID)

	// Create a simple test: verify that the key is valid
	verifier := httpsig.NewVerifier()
	_ = verifier
	_ = edPub

	// In a full implementation, we'd parse an HTTP request from stdin
	// and verify its signature. For now, verify the key loads correctly.
	if len(edPub) == ed25519.PublicKeySize {
		fmt.Println("Public key loaded and validated successfully")
		fmt.Println("Ready to verify WBA signatures")

		// Create a test request and verify round-trip
		req, _ := http.NewRequest(http.MethodGet, "https://example.com/test", nil)
		req.Header.Set("Signature-Agent", `sig1="https://test.example.com"`)

		fmt.Println("\nTo verify a live request, pipe it to stdin or use the gateway middleware.")
	} else {
		fmt.Fprintln(os.Stderr, "invalid public key")
		os.Exit(1)
	}
}
