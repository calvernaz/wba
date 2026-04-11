// e2e_test runs an end-to-end integration test of the WBA platform.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/gateway"
	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
	"github.com/calvernaz/wba/pkg/nonce"
	"github.com/calvernaz/wba/pkg/registration"
	"github.com/calvernaz/wba/pkg/resolver"
)

func main() {
	store := keystore.NewMemoryStore()

	// Set up API key authentication
	apiKeyStore := authn.NewMemoryAPIKeyStore()
	apiKeyPlaintext, apiKeyRecord, _ := authn.GenerateAPIKey("tenant-1", "e2e-test")
	apiKeyStore.CreateAPIKey(context.Background(), apiKeyRecord)
	apiKeyAuth := authn.NewAPIKeyAuthenticator(apiKeyStore)
	authMiddleware := authn.Middleware(apiKeyAuth)

	regHandler := registration.NewHandler(store)
	dirHandler := directory.NewHandler(store)
	res := resolver.NewDualResolver(store)
	gwMiddleware := gateway.Middleware(gateway.Config{
		Resolver:    res,
		NoncePolicy: nonce.NonePolicy{},
		RequireWBA:  true,
	})
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"agent_id":"%s","domain":"%s","mode":"%s"}`,
			r.Header.Get(gateway.HeaderAgentID),
			r.Header.Get(gateway.HeaderAgentDomain),
			r.Header.Get(gateway.HeaderVerificationMode))
	})

	mux := http.NewServeMux()
	mux.Handle("/v1/agents/", authMiddleware(regHandler))
	mux.Handle(directory.WellKnownPath, dirHandler)
	mux.Handle("/api/", gwMiddleware(backend))

	server := httptest.NewServer(mux)
	defer server.Close()

	fmt.Println("=== WBA End-to-End Integration Test ===")
	fmt.Println()

	// Step 1: Generate key pair
	fmt.Println("1. Generating Ed25519 key pair...")
	pub, priv, _ := jwkutil.GenerateEd25519()
	kid, _ := jwkutil.Thumbprint(pub)
	privKey, _ := jwkutil.PrivateKeyFromJWK(priv)
	edPriv := privKey.(ed25519.PrivateKey)
	fmt.Printf("   KID: %s\n\n", kid)

	// Step 2: Register agent
	fmt.Println("2. Registering agent with proof of possession...")
	ts := time.Now().Unix()
	proof := registration.CreateProof(edPriv, "acme-bot.com", ts)
	regBody, _ := json.Marshal(registration.RegisterRequest{
		AgentDomain:  "acme-bot.com",
		AgentName:    "ACME Bot",
		PublicKeyJWK: pub,
		Proof:        proof,
		Timestamp:    ts,
	})

	regReq, _ := http.NewRequest("POST", server.URL+"/v1/agents/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("Authorization", "Bearer "+apiKeyPlaintext)
	resp, _ := http.DefaultClient.Do(regReq)
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("   Status: %d\n", resp.StatusCode)

	var regResp registration.RegisterResponse
	json.Unmarshal(respBody, &regResp)
	fmt.Printf("   Agent ID: %s\n", regResp.AgentID)
	fmt.Printf("   KID: %s\n\n", regResp.KID)

	// Step 3: Fetch directory
	fmt.Println("3. Fetching agent's JWKS directory...")
	dirReq, _ := http.NewRequest(http.MethodGet, server.URL+directory.WellKnownPath, nil)
	dirReq.Host = "acme-bot.com"
	dirResp, _ := http.DefaultClient.Do(dirReq)
	dirBody, _ := io.ReadAll(dirResp.Body)
	dirResp.Body.Close()
	fmt.Printf("   Status: %d\n", dirResp.StatusCode)
	fmt.Printf("   Content-Type: %s\n", dirResp.Header.Get("Content-Type"))

	var dirJSON directory.DirectoryResponse
	json.Unmarshal(dirBody, &dirJSON)
	fmt.Printf("   Keys: %d\n", len(dirJSON.Keys))
	if len(dirJSON.Keys) > 0 {
		fmt.Printf("   Key KID: %s\n", dirJSON.Keys[0].KID)
	}
	fmt.Println()

	// Step 4: Send signed request through gateway
	fmt.Println("4. Sending WBA-signed request through verification gateway...")
	apiReq, _ := http.NewRequest(http.MethodGet, server.URL+"/api/data", nil)
	apiReq.Header.Set("Signature-Agent", `sig1="https://acme-bot.com"`)

	signer := httpsig.NewSigner("sig1", edPriv, httpsig.SignatureParams{
		KeyID:      kid,
		Algorithm:  "ed25519",
		Tag:        "web-bot-auth",
		Components: httpsig.WBAComponents("sig1"),
		Created:    time.Now().Unix(),
		Expires:    time.Now().Add(time.Hour).Unix(),
		Nonce:      "e2e-test-nonce",
	})
	signer.ApplyToRequest(apiReq)

	apiResp, _ := http.DefaultClient.Do(apiReq)
	apiBody, _ := io.ReadAll(apiResp.Body)
	apiResp.Body.Close()
	fmt.Printf("   Status: %d\n", apiResp.StatusCode)
	fmt.Printf("   Response: %s\n\n", string(apiBody))

	// Step 5: Send unsigned request (should be rejected)
	fmt.Println("5. Sending unsigned request (should be rejected)...")
	unsignedReq, _ := http.NewRequest(http.MethodGet, server.URL+"/api/data", nil)
	unsignedResp, _ := http.DefaultClient.Do(unsignedReq)
	unsignedBody, _ := io.ReadAll(unsignedResp.Body)
	unsignedResp.Body.Close()
	fmt.Printf("   Status: %d (expected 401)\n", unsignedResp.StatusCode)
	fmt.Printf("   Body: %s\n", string(unsignedBody))

	fmt.Println("\n=== All E2E steps completed! ===")
}
