// Package directory implements the HTTP Message Signatures Directory
// (draft-meunier-http-message-signatures-directory-05).
//
// It provides:
//   - Serving JWKS directories for hosted agents
//   - Fetching and validating remote agent directories
//   - Directory self-signature validation (§5.2 binding)
package directory

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keystore"
)

// ContentType is the required media type for directory responses.
const ContentType = "application/http-message-signatures-directory+json"

// WellKnownPath is the well-known URI path for the directory.
const WellKnownPath = "/.well-known/http-message-signatures-directory"

// DirectoryResponse is the JSON body of a directory response.
type DirectoryResponse struct {
	Keys []jwkutil.JWK `json:"keys"`
}

// Handler serves hosted agent directories.
type Handler struct {
	store keystore.Store
	log   *slog.Logger
}

// NewHandler creates a directory handler backed by the given store.
func NewHandler(store keystore.Store, opts ...HandlerOption) *Handler {
	h := &Handler{store: store, log: slog.Default()}
	for _, o := range opts {
		o(h)
	}
	h.log = h.log.With("component", "directory")
	return h
}

// HandlerOption configures a directory Handler.
type HandlerOption func(*Handler)

// WithLogger sets the logger for the directory handler.
func WithLogger(l *slog.Logger) HandlerOption {
	return func(h *Handler) { h.log = l }
}

// ServeHTTP handles requests for the directory.
// It supports two routing modes:
//   - Subdomain: Host header contains "<agent-domain>" → lookup by domain
//   - Path: URL path contains /directories/{tenant}/{agent-id}/.well-known/... → tenant-scoped lookup
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()

	// Try path-based routing first: /directories/{tenant}/{agent-id}/.well-known/http-message-signatures-directory
	tenantID, agentID, ok := extractTenantAgentFromPath(r.URL.Path)
	if ok {
		h.log.Debug("serving directory by tenant/agent", "tenant_id", tenantID, "agent_id", agentID)
		h.serveByTenantAgent(ctx, w, tenantID, agentID)
		return
	}

	// Fall back to subdomain-based routing
	domain := extractDomain(r.Host)
	h.log.Debug("serving directory by domain", "domain", domain)
	h.serveByDomain(ctx, w, domain)
}

func (h *Handler) serveByTenantAgent(ctx context.Context, w http.ResponseWriter, tenantID, agentID string) {
	agent, err := h.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		http.Error(w, "agent not found", http.StatusNotFound)
		return
	}
	if agent.Status != keystore.StatusActive {
		http.Error(w, "agent not active", http.StatusForbidden)
		return
	}
	keys, err := h.store.GetActiveKeys(ctx, agentID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Filter keys to only those belonging to this tenant
	var tenantKeys []keystore.StoredKey
	for _, k := range keys {
		if k.TenantID == tenantID {
			tenantKeys = append(tenantKeys, k)
		}
	}
	if len(tenantKeys) == 0 {
		http.Error(w, "agent not found", http.StatusNotFound)
		return
	}
	h.writeDirectory(w, tenantKeys)
}

func (h *Handler) serveByDomain(ctx context.Context, w http.ResponseWriter, domain string) {
	agent, err := h.store.GetAgentByDomain(ctx, domain)
	if err != nil {
		http.Error(w, "agent not found", http.StatusNotFound)
		return
	}
	if agent.Status != keystore.StatusActive {
		http.Error(w, "agent not active", http.StatusForbidden)
		return
	}

	keys, err := h.store.GetActiveKeys(ctx, agent.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h.writeDirectory(w, keys)
}

func (h *Handler) writeDirectory(w http.ResponseWriter, keys []keystore.StoredKey) {
	dir := DirectoryResponse{}
	var minExpiry time.Time

	for _, k := range keys {
		pubJWK := k.PublicKey
		pubJWK.NBF = k.NotBefore.Unix()
		pubJWK.EXP = k.ExpiresAt.Unix()
		dir.Keys = append(dir.Keys, pubJWK)

		if minExpiry.IsZero() || k.ExpiresAt.Before(minExpiry) {
			minExpiry = k.ExpiresAt
		}
	}

	if len(dir.Keys) == 0 {
		http.Error(w, "no active keys", http.StatusNotFound)
		return
	}

	body, err := json.Marshal(dir)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Set cache control based on nearest key expiry
	ttl := time.Until(minExpiry)
	if ttl < 0 {
		ttl = 0
	}
	maxAge := int(ttl.Seconds())
	if maxAge > 86400 {
		maxAge = 86400 // cap at 24h
	}

	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", maxAge))

	// Include stored directory self-signatures if available
	for _, k := range keys {
		if len(k.DirectorySig) > 0 && k.DirectoryInput != "" {
			// Append to Signature and Signature-Input headers
			appendSignatureHeaders(w, k)
		}
	}

	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

func appendSignatureHeaders(w http.ResponseWriter, k keystore.StoredKey) {
	// The stored signatures were created by the client at registration time
	existing := w.Header().Get("Signature-Input")
	if existing != "" {
		w.Header().Set("Signature-Input", existing+", "+k.DirectoryInput)
	} else {
		w.Header().Set("Signature-Input", k.DirectoryInput)
	}

	// SFV dictionary keys must be lowercase alpha start; derive a safe label
	label := safeSFVLabel(k.KID)
	sigVal := fmt.Sprintf("%s=:%s:", label, base64Encode(k.DirectorySig))
	existingSig := w.Header().Get("Signature")
	if existingSig != "" {
		w.Header().Set("Signature", existingSig+", "+sigVal)
	} else {
		w.Header().Set("Signature", sigVal)
	}
}

// safeSFVLabel converts a KID (base64url) into a valid SFV dictionary key.
// SFV keys: lcalpha *( lcalpha / DIGIT / "_" / "-" / "." / "*" )
func safeSFVLabel(kid string) string {
	var b strings.Builder
	b.WriteString("dir")
	for i := 0; i < len(kid) && b.Len() < 16; i++ {
		ch := kid[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '_', ch == '-', ch == '.', ch == '*':
			b.WriteByte(ch)
		case ch >= 'A' && ch <= 'Z':
			b.WriteByte(ch + 32) // lowercase
		}
	}
	return b.String()
}

// findKeysByAgentID searches for active keys by agent ID across all tenants.
func (h *Handler) findKeysByAgentID(ctx context.Context, agentID string) ([]keystore.StoredKey, error) {
	return h.store.GetActiveKeys(ctx, agentID)
}

func extractTenantAgentFromPath(path string) (string, string, bool) {
	// Pattern: /directories/{tenant}/{agent-id}/.well-known/http-message-signatures-directory
	const prefix = "/directories/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	rest := path[len(prefix):]

	// Extract tenant
	idx := strings.Index(rest, "/")
	if idx == -1 {
		return "", "", false
	}
	tenantID := rest[:idx]
	rest = rest[idx+1:]

	// Extract agent-id
	idx = strings.Index(rest, "/")
	if idx == -1 {
		return "", "", false
	}
	agentID := rest[:idx]
	remaining := rest[idx:]
	if remaining != WellKnownPath {
		return "", "", false
	}
	if tenantID == "" || agentID == "" {
		return "", "", false
	}
	return tenantID, agentID, true
}

func extractDomain(host string) string {
	// Strip port
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}
	return host
}

func base64Encode(data []byte) string {
	return encodeBase64(data)
}

// encodeBase64 uses standard base64 encoding (as required for HTTP sig byte sequences).
func encodeBase64(data []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	if len(data) == 0 {
		return ""
	}
	result := make([]byte, ((len(data)+2)/3)*4)
	n := 0
	for i := 0; i < len(data); i += 3 {
		var b uint32
		remaining := len(data) - i
		switch {
		case remaining >= 3:
			b = uint32(data[i])<<16 | uint32(data[i+1])<<8 | uint32(data[i+2])
			result[n] = enc[b>>18&0x3F]
			result[n+1] = enc[b>>12&0x3F]
			result[n+2] = enc[b>>6&0x3F]
			result[n+3] = enc[b&0x3F]
		case remaining == 2:
			b = uint32(data[i])<<16 | uint32(data[i+1])<<8
			result[n] = enc[b>>18&0x3F]
			result[n+1] = enc[b>>12&0x3F]
			result[n+2] = enc[b>>6&0x3F]
			result[n+3] = '='
		case remaining == 1:
			b = uint32(data[i]) << 16
			result[n] = enc[b>>18&0x3F]
			result[n+1] = enc[b>>12&0x3F]
			result[n+2] = '='
			result[n+3] = '='
		}
		n += 4
	}
	return string(result[:n])
}

// --- Remote Directory Fetching ---

// FetchResult holds a fetched directory response along with cache metadata.
type FetchResult struct {
	Directory      *DirectoryResponse
	MaxAge         time.Duration // from Cache-Control: max-age=N; 0 means not present
	Signature      string        // raw Signature header value
	SignatureInput string        // raw Signature-Input header value
	Authority      string        // request authority (host) used for the fetch
}

// RemoteClient fetches and validates remote agent directories.
type RemoteClient struct {
	httpClient  *http.Client
	baseURLOverride string // for testing only; when set, replaces https://<domain>
}

// NewRemoteClient creates a client for fetching remote directories.
func NewRemoteClient() *RemoteClient {
	return &RemoteClient{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// SetHTTPClient replaces the HTTP client (useful for testing).
func (c *RemoteClient) SetHTTPClient(hc *http.Client) {
	c.httpClient = hc
}

// SetBaseURLForTest overrides the base URL used for fetching (useful for testing).
// When set, requests go to baseURL + WellKnownPath instead of https://<domain> + WellKnownPath.
func (c *RemoteClient) SetBaseURLForTest(base string) {
	c.baseURLOverride = base
}

func (c *RemoteClient) buildURL(agentDomain string) string {
	if c.baseURLOverride != "" {
		return c.baseURLOverride + WellKnownPath
	}
	return "https://" + agentDomain + WellKnownPath
}

// FetchDirectory fetches the key directory from a remote agent domain.
// It returns only the directory response for backward compatibility.
func (c *RemoteClient) FetchDirectory(ctx context.Context, agentDomain string) (*DirectoryResponse, error) {
	result, err := c.FetchDirectoryWithMeta(ctx, agentDomain)
	if err != nil {
		return nil, err
	}
	return result.Directory, nil
}

// FetchDirectoryWithMeta fetches the key directory along with cache metadata
// extracted from the HTTP response (e.g. Cache-Control max-age).
func (c *RemoteClient) FetchDirectoryWithMeta(ctx context.Context, agentDomain string) (*FetchResult, error) {
	url := c.buildURL(agentDomain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("directory: create request: %w", err)
	}
	req.Header.Set("Accept", ContentType)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("directory: fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory: %s returned %d", url, resp.StatusCode)
	}

	// Validate content type
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, ContentType) {
		return nil, fmt.Errorf("directory: %s returned unexpected Content-Type %q", url, ct)
	}

	var dir DirectoryResponse
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		return nil, fmt.Errorf("directory: decode response: %w", err)
	}

	maxAge := parseMaxAge(resp.Header.Get("Cache-Control"))

	return &FetchResult{
		Directory:      &dir,
		MaxAge:         maxAge,
		Signature:      resp.Header.Get("Signature"),
		SignatureInput: resp.Header.Get("Signature-Input"),
		Authority:      req.URL.Host,
	}, nil
}

// parseMaxAge extracts the max-age value from a Cache-Control header.
// Returns 0 if no valid max-age is found or if no-store/no-cache directives are present.
func parseMaxAge(cc string) time.Duration {
	if cc == "" {
		return 0
	}

	// If no-store or no-cache is present, don't cache based on this header
	lower := strings.ToLower(cc)
	if strings.Contains(lower, "no-store") || strings.Contains(lower, "no-cache") {
		return 0
	}

	const prefix = "max-age="
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, prefix) {
			val := part[len(prefix):]
			var secs int
			for _, ch := range val {
				if ch < '0' || ch > '9' {
					break
				}
				secs = secs*10 + int(ch-'0')
			}
			if secs > 0 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	return 0
}

// FindKeyInDirectory looks up a key by kid in a directory response.
func FindKeyInDirectory(dir *DirectoryResponse, kid string) *jwkutil.JWK {
	for i := range dir.Keys {
		if dir.Keys[i].KID == kid {
			return &dir.Keys[i]
		}
	}
	return nil
}
