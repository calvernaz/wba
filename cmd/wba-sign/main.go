package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/jwkutil"
)

// headerFlags collects repeatable -header flags.
type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(value string) error {
	*h = append(*h, value)
	return nil
}

func main() {
	keyPath := flag.String("key", "", "path to private JWK file (required)")
	urlFlag := flag.String("url", "", "target URL (required)")
	method := flag.String("method", "GET", "HTTP method")
	agentURL := flag.String("agent-url", "https://example.bot", "Signature-Agent value (agent directory URL)")
	body := flag.String("body", "", "request body string (for POST/PUT)")
	dryRun := flag.Bool("dry-run", false, "print signed request headers without sending")
	ttl := flag.Duration("ttl", 5*time.Minute, "signature validity duration")

	var headers headerFlags
	flag.Var(&headers, "header", "extra header as \"Key: Value\" (repeatable)")

	flag.Parse()

	if *keyPath == "" || *urlFlag == "" {
		fmt.Fprintln(os.Stderr, "error: -key and -url are required")
		flag.Usage()
		os.Exit(1)
	}

	if *agentURL == "" {
		fatal("-agent-url is required for WBA signing (Signature-Agent is a signed component)")
	}

	// Reject user-supplied signature headers; these are managed by the signing process.
	for _, h := range headers {
		k, _, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "signature", "signature-input", "signature-agent":
			fatal("header %q is managed by the signing process and cannot be set manually", strings.TrimSpace(k))
		}
	}

	// 1. Read and parse the private JWK file.
	data, err := os.ReadFile(*keyPath)
	if err != nil {
		fatal("reading key file: %v", err)
	}
	var jwk jwkutil.JWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		fatal("parsing JWK: %v", err)
	}

	// 2. Extract Ed25519 private key.
	privKey, err := jwkutil.PrivateKeyFromJWK(jwk)
	if err != nil {
		fatal("extracting private key: %v", err)
	}
	if _, ok := privKey.(ed25519.PrivateKey); !ok {
		fatal("expected Ed25519 private key, got %T", privKey)
	}

	kid := jwk.KID
	if kid == "" {
		fatal("JWK file missing kid field")
	}

	// 3. Build the HTTP request.
	var bodyReader io.Reader
	if *body != "" {
		bodyReader = strings.NewReader(*body)
	}
	req, err := http.NewRequest(strings.ToUpper(*method), *urlFlag, bodyReader)
	if err != nil {
		fatal("creating request: %v", err)
	}

	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			fatal("invalid header format (expected \"Key: Value\"): %s", h)
		}
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}

	// 4. Set Signature-Agent BEFORE signing (it's a signed component).
	req.Header.Set("Signature-Agent", fmt.Sprintf("sig1=%q", *agentURL))

	// 5. Create signer and sign.
	params, err := httpsig.WBAParams(kid, "sig1", *ttl)
	if err != nil {
		fatal("creating signature params: %v", err)
	}

	signer := httpsig.NewSigner("sig1", privKey, params)
	if err := signer.ApplyToRequest(req); err != nil {
		fatal("signing request: %v", err)
	}

	// 6. Output.
	if *dryRun {
		fmt.Println("[dry-run] Would send:")
		printRequest(req)
		return
	}

	printRequest(req)
	fmt.Println()

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fatal("sending request: %v", err)
	}
	defer resp.Body.Close()

	fmt.Printf("← %s\n", resp.Status)
	printHeaders(resp.Header)
	fmt.Println()

	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		fatal("reading response body: %v", err)
	}
	fmt.Println()
}

func printRequest(req *http.Request) {
	fmt.Printf("→ %s %s\n", req.Method, req.URL)
	printHeaders(req.Header)
}

func printHeaders(h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Printf("  %s: %s\n", k, v)
		}
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
