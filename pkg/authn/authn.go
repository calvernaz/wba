// Package authn provides authentication for the WBA management API.
//
// It defines an [Authenticator] interface so that different mechanisms
// (API keys, OAuth 2.0, mTLS, …) can be plugged in without changing
// the handlers that consume the authenticated identity.
package authn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// Identity represents an authenticated caller.
type Identity struct {
	TenantID string // owning tenant
	Method   string // e.g. "api_key", "oauth2"
	KeyID    string // identifier of the credential used (for audit)
}

// --- Errors ---------------------------------------------------------------

// ErrNotApplicable means the authenticator found no credentials it
// recognises (e.g. no Bearer token). A [ChainAuthenticator] will
// fall through to the next authenticator.
var ErrNotApplicable = errors.New("authn: not applicable")

// AuthError is returned when credentials are present but invalid.
type AuthError struct {
	Code    int    // suggested HTTP status (401, 500)
	Message string // safe for the response body
	Err     error  // underlying error (logged, not sent)
}

func (e *AuthError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *AuthError) Unwrap() error { return e.Err }

// Convenience constructors.

func ErrUnauthorized(msg string, cause error) *AuthError {
	return &AuthError{Code: http.StatusUnauthorized, Message: msg, Err: cause}
}

func ErrInternal(msg string, cause error) *AuthError {
	return &AuthError{Code: http.StatusInternalServerError, Message: msg, Err: cause}
}

// --- Interface ------------------------------------------------------------

// Authenticator extracts an identity from a request.
//
// Return [ErrNotApplicable] when no relevant credentials are present.
// Return an [*AuthError] when credentials are present but invalid.
type Authenticator interface {
	Authenticate(r *http.Request) (*Identity, error)
}

// --- ChainAuthenticator ---------------------------------------------------

// ChainAuthenticator tries authenticators in order.
// It stops on the first success or the first hard error (non-ErrNotApplicable).
type ChainAuthenticator struct {
	auths []Authenticator
}

// NewChain creates a [ChainAuthenticator] from one or more authenticators.
func NewChain(auths ...Authenticator) *ChainAuthenticator {
	return &ChainAuthenticator{auths: auths}
}

func (c *ChainAuthenticator) Authenticate(r *http.Request) (*Identity, error) {
	for _, a := range c.auths {
		id, err := a.Authenticate(r)
		if err == nil {
			return id, nil
		}
		if errors.Is(err, ErrNotApplicable) {
			continue
		}
		return nil, err // hard error — stop
	}
	return nil, ErrNotApplicable
}

// --- Context helpers ------------------------------------------------------

type ctxKey struct{}

// ContextWithIdentity stores the identity in a context.
func ContextWithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// IdentityFromContext retrieves the identity, or nil if absent.
func IdentityFromContext(ctx context.Context) *Identity {
	id, _ := ctx.Value(ctxKey{}).(*Identity)
	return id
}

// --- Middleware ------------------------------------------------------------

// MiddlewareOption configures the auth middleware.
type MiddlewareOption func(*mwCfg)

type mwCfg struct {
	log   *slog.Logger
	realm string
}

// WithLogger sets the middleware logger.
func WithLogger(l *slog.Logger) MiddlewareOption {
	return func(c *mwCfg) { c.log = l }
}

// WithRealm sets the WWW-Authenticate realm.
func WithRealm(r string) MiddlewareOption {
	return func(c *mwCfg) { c.realm = r }
}

// Middleware returns HTTP middleware that authenticates requests.
// Unauthenticated requests receive a 401 with WWW-Authenticate.
func Middleware(auth Authenticator, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := &mwCfg{log: slog.Default(), realm: "wba"}
	for _, o := range opts {
		o(cfg)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := auth.Authenticate(r)
			if err != nil {
				var ae *AuthError
				if errors.As(err, &ae) {
					cfg.log.Warn("authentication failed",
						"status", ae.Code, "message", ae.Message, "error", ae.Err,
						"remote", r.RemoteAddr)
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s"`, cfg.realm))
					writeError(w, ae.Code, ae.Message)
					return
				}
				// ErrNotApplicable — no credentials at all
				cfg.log.Debug("no credentials provided", "remote", r.RemoteAddr)
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s"`, cfg.realm))
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}

			ctx := ContextWithIdentity(r.Context(), id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}
