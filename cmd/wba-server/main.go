// wba-server is the main WBA platform server.
//
// It runs:
//   - Registration API (/v1/agents/*)
//   - Directory server (/.well-known/http-message-signatures-directory)
//   - Verification gateway (middleware on proxied requests)
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/gateway"
	"github.com/calvernaz/wba/pkg/keystore"
	"github.com/calvernaz/wba/pkg/nonce"
	"github.com/calvernaz/wba/pkg/registration"
	"github.com/calvernaz/wba/pkg/resolver"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr("WBA_ADDR", ":8080"), "listen address")
	nonceMode := flag.String("nonce", envOr("WBA_NONCE", "none"), "nonce policy: none, required, time-window")
	requireWBA := flag.Bool("require-wba", envOr("WBA_REQUIRE_WBA", "false") == "true", "require WBA signatures on all proxied requests")
	dsn := flag.String("dsn", envOr("WBA_DSN", ""), "PostgreSQL connection string (empty = in-memory store)")
	flag.Parse()

	var store keystore.Store
	if *dsn != "" {
		log.Printf("[wba] connecting to PostgreSQL...")
		pgStore, err := keystore.NewPostgresStore(*dsn)
		if err != nil {
			log.Fatalf("[wba] failed to connect to PostgreSQL: %v", err)
		}
		defer pgStore.Close()
		store = pgStore
	} else {
		store = keystore.NewMemoryStore()
	}
	logger := log.New(os.Stdout, "[wba] ", log.LstdFlags|log.Lshortfile)

	// Registration API
	regHandler := registration.NewHandler(store)

	// Directory server
	dirHandler := directory.NewHandler(store)

	// Key resolver
	res := resolver.NewDualResolver(store)

	// Nonce policy
	var noncePolicy nonce.Policy
	switch *nonceMode {
	case "required":
		noncePolicy = nonce.RequiredPolicy{}
	case "time-window":
		noncePolicy = nonce.NewTimeWindowPolicy()
	default:
		noncePolicy = nonce.NonePolicy{}
	}

	// Gateway middleware
	gwMiddleware := gateway.Middleware(gateway.Config{
		Resolver:    res,
		NoncePolicy: noncePolicy,
		RequireWBA:  *requireWBA,
		OnVerified: func(r *http.Request, identity *resolver.AgentIdentity) {
			logger.Printf("verified agent=%s domain=%s kid=%s mode=%s %s %s",
				identity.AgentID, identity.Domain, identity.KID[:8]+"...", identity.Mode,
				r.Method, r.URL.Path)
		},
	})

	// Example backend (echo handler)
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"message":"hello","agent_id":"%s","agent_domain":"%s","mode":"%s"}`,
			r.Header.Get(gateway.HeaderAgentID),
			r.Header.Get(gateway.HeaderAgentDomain),
			r.Header.Get(gateway.HeaderVerificationMode))
	})

	// Router
	mux := http.NewServeMux()

	// Registration API routes
	mux.Handle("/v1/agents/", regHandler)

	// Directory routes
	mux.Handle(directory.WellKnownPath, dirHandler)
	mux.Handle("/directories/", dirHandler)

	// Proxied API routes (behind gateway)
	mux.Handle("/api/", gwMiddleware(backend))

	// Health check
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, err := fmt.Fprint(w, `{"status":"ok"}`)
		if err != nil {
			return
		}
	})

	logger.Printf("starting WBA platform on %s", *addr)
	logger.Printf("  registration: /v1/agents/*")
	logger.Printf("  directory:    %s", directory.WellKnownPath)
	logger.Printf("  gateway:      /api/* (require-wba=%v, nonce=%s)", *requireWBA, *nonceMode)

	if err := http.ListenAndServe(*addr, mux); err != nil {
		logger.Fatalf("server error: %v", err)
	}
}
