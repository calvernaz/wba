package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"
)

// APIKeyPrefix identifies WBA API keys in logs and secret scanners.
const APIKeyPrefix = "wba_sk_"

// APIKey represents a stored API key record.
type APIKey struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	KeyHash   string    `json:"-"` // never expose
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// APIKeyStore is the persistence interface for API keys.
type APIKeyStore interface {
	LookupByKeyHash(ctx context.Context, hash string) (*APIKey, error)
	CreateAPIKey(ctx context.Context, key APIKey) error
	ListAPIKeys(ctx context.Context, tenantID string) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, keyID string) error
	DeleteAPIKey(ctx context.Context, keyID string) error
}

// APIKeyAuthenticator authenticates requests via Bearer tokens with
// the [APIKeyPrefix] prefix.
type APIKeyAuthenticator struct {
	store APIKeyStore
}

// NewAPIKeyAuthenticator creates an authenticator backed by the given store.
func NewAPIKeyAuthenticator(store APIKeyStore) *APIKeyAuthenticator {
	return &APIKeyAuthenticator{store: store}
}

func (a *APIKeyAuthenticator) Authenticate(r *http.Request) (*Identity, error) {
	hdr := r.Header.Get("Authorization")
	if hdr == "" {
		return nil, ErrNotApplicable
	}

	token, ok := strings.CutPrefix(hdr, "Bearer ")
	if !ok {
		return nil, ErrNotApplicable
	}

	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, APIKeyPrefix) {
		return nil, ErrNotApplicable
	}

	hash := HashKey(token)
	key, err := a.store.LookupByKeyHash(r.Context(), hash)
	if err != nil {
		return nil, ErrInternal("authentication service error", err)
	}
	if key == nil {
		return nil, ErrUnauthorized("invalid API key", nil)
	}

	if key.Status != "active" {
		return nil, ErrUnauthorized("API key revoked", nil)
	}

	if !key.ExpiresAt.IsZero() && time.Now().After(key.ExpiresAt) {
		return nil, ErrUnauthorized("API key expired", nil)
	}

	return &Identity{
		TenantID: key.TenantID,
		Method:   "api_key",
		KeyID:    key.ID,
	}, nil
}

// --- Key generation -------------------------------------------------------

// GenerateAPIKey creates a new API key. It returns the plaintext key
// (to be shown once to the user) and the APIKey record (with hash)
// ready to be stored.
func GenerateAPIKey(tenantID, name string) (plaintext string, key APIKey, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", APIKey{}, err
	}
	plaintext = APIKeyPrefix + base64.RawURLEncoding.EncodeToString(b)

	idBytes := make([]byte, 12)
	rand.Read(idBytes)

	key = APIKey{
		ID:        base64.RawURLEncoding.EncodeToString(idBytes),
		TenantID:  tenantID,
		KeyHash:   HashKey(plaintext),
		Name:      name,
		Status:    "active",
		CreatedAt: time.Now(),
	}
	return plaintext, key, nil
}

// HashKey returns the hex-encoded SHA-256 of a plaintext API key.
func HashKey(plaintext string) string {
	h := sha256.Sum256([]byte(plaintext))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// --- In-memory store (dev / testing) --------------------------------------

// MemoryAPIKeyStore is a thread-safe in-memory [APIKeyStore].
type MemoryAPIKeyStore struct {
	mu   sync.RWMutex
	keys map[string]*APIKey // keyed by hash
}

// NewMemoryAPIKeyStore creates an empty in-memory store.
func NewMemoryAPIKeyStore() *MemoryAPIKeyStore {
	return &MemoryAPIKeyStore{keys: make(map[string]*APIKey)}
}

func (s *MemoryAPIKeyStore) LookupByKeyHash(_ context.Context, hash string) (*APIKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[hash]
	if !ok {
		return nil, nil
	}
	cp := *k
	return &cp, nil
}

func (s *MemoryAPIKeyStore) CreateAPIKey(_ context.Context, key APIKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key.KeyHash] = &key
	return nil
}

func (s *MemoryAPIKeyStore) ListAPIKeys(_ context.Context, tenantID string) ([]APIKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []APIKey
	for _, k := range s.keys {
		if k.TenantID == tenantID {
			cp := *k
			result = append(result, cp)
		}
	}
	return result, nil
}

func (s *MemoryAPIKeyStore) RevokeAPIKey(_ context.Context, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID == keyID {
			k.Status = "revoked"
			return nil
		}
	}
	return nil
}

func (s *MemoryAPIKeyStore) DeleteAPIKey(_ context.Context, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, k := range s.keys {
		if k.ID == keyID {
			delete(s.keys, hash)
			return nil
		}
	}
	return nil
}
