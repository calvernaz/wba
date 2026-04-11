// wba-register registers an agent with a WBA platform.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/registration"
)

func main() {
	serverURL := flag.String("server", "http://localhost:8080", "WBA platform URL")
	apiKey := flag.String("api-key", "", "API key for authentication (or WBA_API_KEY env var)")
	domain := flag.String("domain", "", "agent domain")
	name := flag.String("name", "", "agent name")
	privKeyFile := flag.String("key", "private.jwk", "path to private key JWK file")
	flag.Parse()

	key := *apiKey
	if key == "" {
		key = os.Getenv("WBA_API_KEY")
	}
	if key == "" || *domain == "" {
		fmt.Fprintln(os.Stderr, "usage: wba-register -api-key KEY -domain DOMAIN [-name NAME] [-key private.jwk]")
		os.Exit(1)
	}

	// Load private key
	privData, err := os.ReadFile(*privKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading key file: %v\n", err)
		os.Exit(1)
	}

	var privJWK jwkutil.JWK
	if err := json.Unmarshal(privData, &privJWK); err != nil {
		fmt.Fprintf(os.Stderr, "error parsing key: %v\n", err)
		os.Exit(1)
	}

	cryptoPriv, err := jwkutil.PrivateKeyFromJWK(privJWK)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error extracting private key: %v\n", err)
		os.Exit(1)
	}
	edPriv, ok := cryptoPriv.(ed25519.PrivateKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "only Ed25519 keys are supported")
		os.Exit(1)
	}

	pubJWK := jwkutil.PublicJWK(privJWK)

	// Create proof of possession
	ts := time.Now().Unix()
	proof := registration.CreateProof(edPriv, *domain, ts)

	// Build request
	reqBody := registration.RegisterRequest{
		AgentDomain:  *domain,
		AgentName:    *name,
		PublicKeyJWK: pubJWK,
		Proof:        proof,
		Timestamp:    ts,
	}

	bodyJSON, _ := json.Marshal(reqBody)
	req, err := http.NewRequest("POST", *serverURL+"/v1/agents/register", bytes.NewReader(bodyJSON))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error building request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error registering: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusCreated {
		fmt.Fprintf(os.Stderr, "registration failed (%d): %s\n", resp.StatusCode, respBody)
		os.Exit(1)
	}

	var regResp registration.RegisterResponse
	json.Unmarshal(respBody, &regResp)

	fmt.Printf("Agent registered successfully:\n")
	fmt.Printf("  Agent ID: %s\n", regResp.AgentID)
	fmt.Printf("  KID:      %s\n", regResp.KID)
	fmt.Printf("  Domain:   %s\n", regResp.Domain)
}
