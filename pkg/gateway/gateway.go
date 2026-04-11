// Package gateway provides HTTP middleware for WBA signature verification.
//
// The gateway intercepts incoming HTTP requests, parses WBA headers
// (Signature, Signature-Input, Signature-Agent), resolves signing keys,
// verifies signatures, and forwards verified requests with identity headers.
package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/httpsig"
	"github.com/calvernaz/wba/pkg/nonce"
	"github.com/calvernaz/wba/pkg/resolver"
)

const (
	// HeaderAgentID is added to verified requests with the agent's internal ID.
	HeaderAgentID = "X-Agent-ID"
	// HeaderAgentDomain is added to verified requests with the agent's domain.
	HeaderAgentDomain = "X-Agent-Domain"
	// HeaderAgentKID is added to verified requests with the key ID used.
	HeaderAgentKID = "X-Agent-KID"
	// HeaderVerificationMode indicates how the key was resolved.
	HeaderVerificationMode = "X-Agent-Verification-Mode"
)

// Config configures the gateway middleware.
type Config struct {
	// Resolver for key lookup (local + federated).
	Resolver resolver.KeyResolver

	// NoncePolicy for replay protection. Defaults to nonce.NonePolicy.
	NoncePolicy nonce.Policy

	// RequireWBA if true, rejects requests without WBA signatures.
	// If false, unsigned requests pass through without identity headers.
	RequireWBA bool

	// Logger for structured logging. Defaults to slog.Default().
	Logger *slog.Logger

	// OnVerified is called after successful verification (optional).
	OnVerified func(r *http.Request, identity *resolver.AgentIdentity)

	// OnRejected is called when verification fails (optional).
	OnRejected func(w http.ResponseWriter, r *http.Request, err error)
}

// Middleware returns HTTP middleware that verifies WBA signatures.
func Middleware(cfg Config) func(http.Handler) http.Handler {
	if cfg.NoncePolicy == nil {
		cfg.NoncePolicy = nonce.NonePolicy{}
	}
	if cfg.OnRejected == nil {
		cfg.OnRejected = defaultOnRejected
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	log := cfg.Logger.With("component", "gateway")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Check for WBA signature presence
			sigInput := r.Header.Get("Signature-Input")
			sig := r.Header.Get("Signature")

			if sigInput == "" || sig == "" {
				if cfg.RequireWBA {
					log.Warn("rejected unsigned request",
						"method", r.Method, "path", r.URL.Path,
						"reason", "missing_headers")
					cfg.OnRejected(w, r, fmt.Errorf("missing WBA signature headers"))
					return
				}
				log.Debug("passthrough unsigned request",
					"method", r.Method, "path", r.URL.Path)
				next.ServeHTTP(w, r)
				return
			}

			// Find WBA signature (tag="web-bot-auth")
			label, params, err := findWBASignature(sigInput)
			if err != nil {
				if cfg.RequireWBA {
					log.Warn("rejected request without WBA tag",
						"method", r.Method, "path", r.URL.Path,
						"error", err)
					cfg.OnRejected(w, r, fmt.Errorf("no WBA signature found: %w", err))
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			// Extract Signature-Agent
			signatureAgent := extractSignatureAgent(r, label)

			// Resolve key
			pubKey, identity, err := cfg.Resolver.Resolve(r.Context(), params.KeyID, signatureAgent)
			if err != nil {
				log.Warn("key resolution failed",
					"method", r.Method, "path", r.URL.Path,
					"kid", params.KeyID, "agent", signatureAgent,
					"error", err)
				cfg.OnRejected(w, r, fmt.Errorf("key resolution failed: %w", err))
				return
			}

			// Extract and verify signature using httpsig
			verifier := httpsig.NewVerifier()
			allParams, signatures, err := verifier.ExtractSignatures(r)
			if err != nil {
				log.Warn("signature extraction failed",
					"method", r.Method, "path", r.URL.Path,
					"error", err)
				cfg.OnRejected(w, r, fmt.Errorf("extract signatures: %w", err))
				return
			}

			// Find the matching signature by label
			var matchedParams *httpsig.VerifyParams
			var matchedSig []byte
			for i, vp := range allParams {
				if vp.Label == label {
					matchedParams = &allParams[i]
					matchedSig = signatures[label]
					break
				}
			}
			if matchedParams == nil || matchedSig == nil {
				log.Warn("WBA label not in Signature header",
					"method", r.Method, "path", r.URL.Path,
					"label", label)
				cfg.OnRejected(w, r, fmt.Errorf("WBA signature label %q not found in Signature header", label))
				return
			}

			if err := verifier.Verify(r, *matchedParams, matchedSig, pubKey); err != nil {
				log.Warn("signature verification failed",
					"method", r.Method, "path", r.URL.Path,
					"kid", identity.KID, "domain", identity.Domain,
					"error", err)
				cfg.OnRejected(w, r, fmt.Errorf("signature verification failed: %w", err))
				return
			}

			// Enforce nonce policy
			if err := cfg.NoncePolicy.Validate(r.Context(), matchedParams.Nonce, matchedParams.Created, matchedParams.Expires); err != nil {
				log.Warn("nonce policy violation",
					"method", r.Method, "path", r.URL.Path,
					"kid", identity.KID,
					"error", err)
				cfg.OnRejected(w, r, fmt.Errorf("nonce policy violation: %w", err))
				return
			}

			// Add identity headers
			r.Header.Set(HeaderAgentDomain, identity.Domain)
			r.Header.Set(HeaderAgentKID, identity.KID)
			r.Header.Set(HeaderVerificationMode, identity.Mode)
			if identity.AgentID != "" {
				r.Header.Set(HeaderAgentID, identity.AgentID)
			}

			log.Info("verified request",
				"method", r.Method, "path", r.URL.Path,
				"agent_id", identity.AgentID, "domain", identity.Domain,
				"kid", identity.KID, "mode", identity.Mode,
				"latency", time.Since(start))

			if cfg.OnVerified != nil {
				cfg.OnVerified(r, identity)
			}

			next.ServeHTTP(w, r)
		})
	}
}

// wbaSignatureInfo holds minimal info extracted from Signature-Input for routing.
type wbaSignatureInfo struct {
	KeyID string
}

// findWBASignature scans Signature-Input for a signature with tag="web-bot-auth".
// Returns the signature label and extracted key info.
func findWBASignature(sigInput string) (string, *wbaSignatureInfo, error) {
	entries := splitSignatureInputs(sigInput)

	for _, entry := range entries {
		label, paramStr, ok := splitLabelAndParams(entry)
		if !ok {
			continue
		}
		if strings.Contains(paramStr, `tag="web-bot-auth"`) {
			info := &wbaSignatureInfo{
				KeyID: extractParam(paramStr, "keyid"),
			}
			return label, info, nil
		}
	}
	return "", nil, fmt.Errorf("no signature with tag=\"web-bot-auth\" found")
}

// extractParam extracts a quoted parameter value from a Signature-Input params string.
func extractParam(params, name string) string {
	search := name + `="`
	idx := strings.Index(params, search)
	if idx == -1 {
		return ""
	}
	start := idx + len(search)
	end := strings.Index(params[start:], `"`)
	if end == -1 {
		return ""
	}
	return params[start : start+end]
}

// splitSignatureInputs splits a Signature-Input header value into individual entries.
// Handles the case where the value is a dictionary (label1=..., label2=...).
func splitSignatureInputs(input string) []string {
	var entries []string
	var current strings.Builder
	depth := 0

	for _, ch := range input {
		switch ch {
		case '(':
			depth++
			current.WriteRune(ch)
		case ')':
			depth--
			current.WriteRune(ch)
		case ',':
			if depth == 0 {
				entries = append(entries, strings.TrimSpace(current.String()))
				current.Reset()
				continue
			}
			current.WriteRune(ch)
		default:
			current.WriteRune(ch)
		}
	}
	if s := strings.TrimSpace(current.String()); s != "" {
		entries = append(entries, s)
	}
	return entries
}

// splitLabelAndParams splits "label=(...);params" into label and the full param string.
func splitLabelAndParams(entry string) (string, string, bool) {
	eq := strings.Index(entry, "=")
	if eq == -1 {
		return "", "", false
	}
	label := strings.TrimSpace(entry[:eq])
	rest := strings.TrimSpace(entry[eq+1:])
	return label, rest, true
}

// extractSignatureAgent extracts the agent domain from the Signature-Agent header.
// Per WBA v04+, Signature-Agent is an sf-dictionary: sig1="https://agent.example"
func extractSignatureAgent(r *http.Request, label string) string {
	sa := r.Header.Get("Signature-Agent")
	if sa == "" {
		return ""
	}

	// Try dictionary format: label="https://domain"
	for _, entry := range strings.Split(sa, ",") {
		entry = strings.TrimSpace(entry)
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[0]) == label {
			val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
			return domainFromURL(val)
		}
	}

	// Fallback: treat as plain URL string
	val := strings.Trim(sa, `"`)
	return domainFromURL(val)
}

func domainFromURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "http://")
	if idx := strings.Index(u, "/"); idx != -1 {
		u = u[:idx]
	}
	return u
}

func defaultOnRejected(w http.ResponseWriter, _ *http.Request, err error) {
	http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
}

// contextKey type for context values.
type contextKey string

const identityKey contextKey = "wba-identity"

// WithIdentity stores the agent identity in the request context.
func WithIdentity(ctx context.Context, identity *resolver.AgentIdentity) context.Context {
	return context.WithValue(ctx, identityKey, identity)
}

// IdentityFromContext retrieves the agent identity from the request context.
func IdentityFromContext(ctx context.Context) *resolver.AgentIdentity {
	v, _ := ctx.Value(identityKey).(*resolver.AgentIdentity)
	return v
}
