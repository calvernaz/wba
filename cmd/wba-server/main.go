// wba-server is the main WBA platform server.
//
// It runs:
//   - Registration API (/v1/agents/*)
//   - Directory server (/.well-known/http-message-signatures-directory)
//   - Verification gateway (middleware on proxied requests)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/calvernaz/wba/pkg/admin"
	"github.com/calvernaz/wba/pkg/authn"
	"github.com/calvernaz/wba/pkg/directory"
	"github.com/calvernaz/wba/pkg/gateway"
	"github.com/calvernaz/wba/pkg/keysource"
	filesource "github.com/calvernaz/wba/pkg/keysource/file"
	"github.com/calvernaz/wba/pkg/keystore"
	"github.com/calvernaz/wba/pkg/nonce"
	"github.com/calvernaz/wba/pkg/ratelimit"
	"github.com/calvernaz/wba/pkg/registration"
	"github.com/calvernaz/wba/pkg/resolver"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseDurationOr(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallback
	}
	return d
}

func main() {
	addr := flag.String("addr", envOr("WBA_ADDR", ":8080"), "listen address")
	nonceMode := flag.String("nonce", envOr("WBA_NONCE", "none"), "nonce policy: none, required, time-window")
	requireWBA := flag.Bool("require-wba", envOr("WBA_REQUIRE_WBA", "false") == "true", "require WBA signatures on all proxied requests")
	dsn := flag.String("dsn", envOr("WBA_DSN", ""), "PostgreSQL connection string (empty = in-memory store)")
	keysourceFileDir := flag.String("keysource-file-dir", envOr("WBA_KEYSOURCE_FILE_DIR", ""), "file-based key source directory")
	keysourceSyncInterval := flag.Duration("keysource-sync-interval", parseDurationOr(envOr("WBA_KEYSOURCE_SYNC_INTERVAL", ""), 5*time.Minute), "key source sync interval")
	adminUser := flag.String("admin-user", envOr("WBA_ADMIN_USER", "admin"), "admin dashboard username")
	adminPass := flag.String("admin-pass", envOr("WBA_ADMIN_PASS", ""), "admin dashboard password (required for admin API)")
	serverDomain := flag.String("server-domain", envOr("WBA_SERVER_DOMAIN", "localhost"), "managed server domain (default for admin-registered agents)")
	flag.Parse()

	// Structured logger
	var handler slog.Handler
	if envOr("WBA_LOG_FORMAT", "json") == "text" {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})
	} else {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)

	var store keystore.Store
	if *dsn != "" {
		logger.Info("connecting to PostgreSQL")
		pgStore, err := keystore.NewPostgresStore(*dsn)
		if err != nil {
			logger.Error("failed to connect to PostgreSQL", "error", err)
			os.Exit(1)
		}
		defer pgStore.Close()
		store = pgStore
	} else {
		store = keystore.NewMemoryStore()
	}

	// Rate limiters
	regLimiter := ratelimit.NewKeyLimiter(10, 20) // 10 req/s, burst 20
	stopRegCleanup := regLimiter.StartCleanup(5 * time.Minute)
	defer stopRegCleanup()

	fetchLimiter := ratelimit.NewFetchLimiter(2, 5, 50, 100) // 2/s per domain, 50/s global

	// API key authentication
	apiKeyStore := authn.NewMemoryAPIKeyStore()

	// Bootstrap: create a default API key if WBA_BOOTSTRAP_TENANT is set
	tenantStore := admin.NewMemoryTenantStore()
	if tenant := envOr("WBA_BOOTSTRAP_TENANT", ""); tenant != "" {
		tenantStore.EnsureTenant(tenant, tenant)
		plaintext, key, err := authn.GenerateAPIKey(tenant, "bootstrap")
		if err != nil {
			logger.Error("failed to generate bootstrap API key", "error", err)
			os.Exit(1)
		}
		if err := apiKeyStore.CreateAPIKey(context.Background(), key); err != nil {
			logger.Error("failed to store bootstrap API key", "error", err)
			os.Exit(1)
		}
		logger.Info("bootstrap API key created (shown once)",
			"tenant", tenant, "key_id", key.ID, "api_key", plaintext)
	}

	apiKeyAuth := authn.NewAPIKeyAuthenticator(apiKeyStore)
	authMiddleware := authn.Middleware(apiKeyAuth, authn.WithLogger(logger))

	// Key source syncer (external key providers → store)
	syncer := keysource.NewSyncer(store,
		keysource.WithInterval(*keysourceSyncInterval),
		keysource.WithSyncLogger(logger),
	)

	if *keysourceFileDir != "" {
		syncer.AddSource(filesource.NewSource(*keysourceFileDir, filesource.WithLogger(logger)))
		logger.Info("file key source configured", "dir", *keysourceFileDir)
	}

	// Start syncer in background (cancelled via syncCancel on shutdown)
	syncCtx, syncCancel := context.WithCancel(context.Background())
	defer syncCancel()
	go syncer.Start(syncCtx)

	// Registration API
	regHandler := registration.NewHandler(store, registration.WithLogger(logger))

	// Directory server
	dirHandler := directory.NewHandler(store, directory.WithLogger(logger))

	// Key resolver
	res := resolver.NewDualResolver(store,
		resolver.WithResolverLogger(logger),
		resolver.WithFetchLimiter(fetchLimiter),
	)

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
		Logger:      logger,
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

	// Admin dashboard API
	if *adminPass != "" {
		adminHandler := admin.NewHandler(admin.Config{
			KeyStore:     store,
			APIKeyStore:  apiKeyStore,
			TenantStore:  tenantStore,
			Logger:       logger,
			ServerDomain: *serverDomain,
			AdminUser:    *adminUser,
			AdminPass:    *adminPass,
		})
		mux.Handle("/admin/", adminHandler)
		logger.Info("admin dashboard API enabled", "user", *adminUser)
	}

	// Registration API routes (auth → rate limit → handler)
	regRateLimited := ratelimit.Middleware(regLimiter, ratelimit.TenantOrIPKey)(regHandler)
	mux.Handle("/v1/agents/", authMiddleware(regRateLimited))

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

	srv := &http.Server{
		Addr:         *addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in a goroutine
	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting WBA platform",
			"addr", *addr,
			"nonce", *nonceMode,
			"require_wba", *requireWBA,
			"store", func() string {
				if *dsn != "" {
					return "postgres"
				}
				return "memory"
			}())
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-quit:
		logger.Info("received shutdown signal", "signal", sig)
	case err := <-errCh:
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}

	// Graceful shutdown with 30s deadline
	syncCancel() // stop key source syncer
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	logger.Info("shutting down server, draining in-flight requests...")
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("shutdown error", "error", err)
		os.Exit(1)
	}
	logger.Info("server stopped gracefully")
}
