// wba-keygen generates Ed25519 key pairs for WBA.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

func main() {
	outDir := flag.String("out", ".", "output directory for key files")
	flag.Parse()

	pub, priv, err := jwkutil.GenerateEd25519()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error generating keys: %v\n", err)
		os.Exit(1)
	}

	kid, err := jwkutil.Thumbprint(pub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error computing thumbprint: %v\n", err)
		os.Exit(1)
	}
	pub.KID = kid
	priv.KID = kid

	// Write public key
	pubJSON, _ := json.MarshalIndent(pub, "", "  ")
	pubPath := *outDir + "/public.jwk"
	if err := os.WriteFile(pubPath, pubJSON, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing public key: %v\n", err)
		os.Exit(1)
	}

	// Write private key
	privJSON, _ := json.MarshalIndent(priv, "", "  ")
	privPath := *outDir + "/private.jwk"
	if err := os.WriteFile(privPath, privJSON, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "error writing private key: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated Ed25519 key pair:\n")
	fmt.Printf("  KID:         %s\n", kid)
	fmt.Printf("  Public key:  %s\n", pubPath)
	fmt.Printf("  Private key: %s\n", privPath)
}
