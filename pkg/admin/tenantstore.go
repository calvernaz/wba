package admin

import (
	"fmt"
	"sync"
	"time"
)

// MemoryTenantStore is a thread-safe in-memory TenantStore for development.
type MemoryTenantStore struct {
	mu      sync.RWMutex
	tenants map[string]*Tenant
	order   []string // insertion order for listing
}

// NewMemoryTenantStore creates an empty in-memory tenant store.
func NewMemoryTenantStore() *MemoryTenantStore {
	return &MemoryTenantStore{
		tenants: make(map[string]*Tenant),
	}
}

func (s *MemoryTenantStore) ListTenants(limit, offset int) ([]Tenant, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	total := len(s.order)
	if offset >= total {
		return []Tenant{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	result := make([]Tenant, 0, end-offset)
	for _, id := range s.order[offset:end] {
		if t, ok := s.tenants[id]; ok {
			result = append(result, *t)
		}
	}
	return result, total, nil
}

func (s *MemoryTenantStore) GetTenant(id string) (*Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tenants[id]
	if !ok {
		return nil, nil
	}
	cp := *t
	return &cp, nil
}

func (s *MemoryTenantStore) CreateTenant(t Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tenants[t.ID]; exists {
		return fmt.Errorf("tenant %q already exists", t.ID)
	}
	s.tenants[t.ID] = &t
	s.order = append(s.order, t.ID)
	return nil
}

func (s *MemoryTenantStore) UpdateTenant(id string, updates TenantUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[id]
	if !ok {
		return fmt.Errorf("tenant %q not found", id)
	}
	if updates.Name != nil {
		t.Name = *updates.Name
	}
	if updates.Status != nil {
		t.Status = *updates.Status
	}
	t.UpdatedAt = time.Now()
	return nil
}

// EnsureTenant creates a tenant if it doesn't exist. Useful for bootstrap.
func (s *MemoryTenantStore) EnsureTenant(id, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tenants[id]; exists {
		return
	}
	now := time.Now()
	s.tenants[id] = &Tenant{
		ID:        id,
		Name:      name,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.order = append(s.order, id)
}
