// Package keystore defines the multi-tenant key storage interface
// and provides a PostgreSQL implementation.
package keystore

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

// AgentStatus represents the registration status of an agent.
type AgentStatus string

const (
	StatusActive    AgentStatus = "active"
	StatusSuspended AgentStatus = "suspended"
	StatusRevoked   AgentStatus = "revoked"
)

// Agent represents a registered agent/bot.
type Agent struct {
	ID          string
	TenantID    string
	Domain      string // e.g. "acme-bot.com"
	Name        string
	Description string
	Status      AgentStatus
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// StoredKey represents a public key stored for an agent.
type StoredKey struct {
	KID            string // JWK Thumbprint
	AgentID        string
	TenantID       string
	PublicKey       jwkutil.JWK
	NotBefore      time.Time
	ExpiresAt      time.Time
	DirectorySig   []byte // stored directory self-signature (from PoP)
	DirectoryInput string // stored Signature-Input for the directory response
	Active         bool
	CreatedAt      time.Time
}

// Store is the interface for multi-tenant key storage.
type Store interface {
	// Agent CRUD
	CreateAgent(ctx context.Context, agent Agent) error
	GetAgent(ctx context.Context, tenantID, agentID string) (*Agent, error)
	GetAgentByDomain(ctx context.Context, domain string) (*Agent, error)
	ListAgents(ctx context.Context, tenantID string) ([]Agent, error)
	UpdateAgentStatus(ctx context.Context, tenantID, agentID string, status AgentStatus) error

	// Key management
	StoreKey(ctx context.Context, key StoredKey) error
	GetKey(ctx context.Context, kid string) (*StoredKey, error)
	GetActiveKeys(ctx context.Context, agentID string) ([]StoredKey, error)
	GetKeysByTenant(ctx context.Context, tenantID string) ([]StoredKey, error)
	RevokeKey(ctx context.Context, kid string) error

	// Lookup for verification
	LookupKeyByKID(ctx context.Context, kid string) (*StoredKey, error)
}

// MemoryStore is an in-memory implementation for testing.
type MemoryStore struct {
	mu     sync.RWMutex
	agents map[string]Agent            // agentID → Agent
	keys   map[string]StoredKey        // kid → StoredKey
	byDomain map[string]string         // domain → agentID
}

// NewMemoryStore creates a new in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		agents:   make(map[string]Agent),
		keys:     make(map[string]StoredKey),
		byDomain: make(map[string]string),
	}
}

func (m *MemoryStore) CreateAgent(_ context.Context, agent Agent) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.agents[agent.ID]; exists {
		return errors.New("keystore: agent already exists")
	}
	if _, exists := m.byDomain[agent.Domain]; exists {
		return errors.New("keystore: domain already registered")
	}

	agent.CreatedAt = time.Now()
	agent.UpdatedAt = time.Now()
	if agent.Status == "" {
		agent.Status = StatusActive
	}
	m.agents[agent.ID] = agent
	m.byDomain[agent.Domain] = agent.ID
	return nil
}

func (m *MemoryStore) GetAgent(_ context.Context, tenantID, agentID string) (*Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	a, ok := m.agents[agentID]
	if !ok || a.TenantID != tenantID {
		return nil, errors.New("keystore: agent not found")
	}
	return &a, nil
}

func (m *MemoryStore) GetAgentByDomain(_ context.Context, domain string) (*Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	agentID, ok := m.byDomain[domain]
	if !ok {
		return nil, errors.New("keystore: agent not found for domain")
	}
	a := m.agents[agentID]
	return &a, nil
}

func (m *MemoryStore) ListAgents(_ context.Context, tenantID string) ([]Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []Agent
	for _, a := range m.agents {
		if a.TenantID == tenantID {
			result = append(result, a)
		}
	}
	return result, nil
}

func (m *MemoryStore) UpdateAgentStatus(_ context.Context, tenantID, agentID string, status AgentStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	a, ok := m.agents[agentID]
	if !ok || a.TenantID != tenantID {
		return errors.New("keystore: agent not found")
	}
	a.Status = status
	a.UpdatedAt = time.Now()
	m.agents[agentID] = a
	return nil
}

func (m *MemoryStore) StoreKey(_ context.Context, key StoredKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key.CreatedAt = time.Now()
	key.Active = true
	m.keys[key.KID] = key
	return nil
}

func (m *MemoryStore) GetKey(_ context.Context, kid string) (*StoredKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	k, ok := m.keys[kid]
	if !ok {
		return nil, errors.New("keystore: key not found")
	}
	return &k, nil
}

func (m *MemoryStore) GetActiveKeys(_ context.Context, agentID string) ([]StoredKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	var result []StoredKey
	for _, k := range m.keys {
		if k.AgentID == agentID && k.Active && now.Before(k.ExpiresAt) {
			result = append(result, k)
		}
	}
	return result, nil
}

func (m *MemoryStore) GetKeysByTenant(_ context.Context, tenantID string) ([]StoredKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []StoredKey
	for _, k := range m.keys {
		if k.TenantID == tenantID && k.Active {
			result = append(result, k)
		}
	}
	return result, nil
}

func (m *MemoryStore) RevokeKey(_ context.Context, kid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.keys[kid]
	if !ok {
		return errors.New("keystore: key not found")
	}
	k.Active = false
	m.keys[kid] = k
	return nil
}

func (m *MemoryStore) LookupKeyByKID(_ context.Context, kid string) (*StoredKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	k, ok := m.keys[kid]
	if !ok {
		return nil, nil // not found = nil, nil (no error, just absent)
	}
	if !k.Active {
		return nil, nil
	}
	now := time.Now()
	if now.Before(k.NotBefore) || now.After(k.ExpiresAt) {
		return nil, nil
	}
	return &k, nil
}

// Ensure MemoryStore implements Store.
var _ Store = (*MemoryStore)(nil)
