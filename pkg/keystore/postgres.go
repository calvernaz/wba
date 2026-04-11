package keystore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/lib/pq"
)

// PostgresStore implements Store backed by PostgreSQL.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore connects to PostgreSQL and returns a store.
func NewPostgresStore(dsn string) (*PostgresStore, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("keystore: open db: %w", err)
	}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("keystore: ping db: %w", err)
	}
	return &PostgresStore{db: db}, nil
}

// Close closes the database connection.
func (s *PostgresStore) Close() error {
	return s.db.Close()
}

func (s *PostgresStore) CreateAgent(ctx context.Context, agent Agent) error {
	if agent.Status == "" {
		agent.Status = StatusActive
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO agents (id, tenant_id, domain, name, description, status)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		agent.ID, agent.TenantID, agent.Domain, agent.Name, agent.Description, string(agent.Status))
	if err != nil {
		return fmt.Errorf("keystore: create agent: %w", err)
	}
	return nil
}

func (s *PostgresStore) DeleteAgent(ctx context.Context, tenantID, agentID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM agents WHERE id = $1 AND tenant_id = $2`,
		agentID, tenantID)
	if err != nil {
		return fmt.Errorf("keystore: delete agent: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("keystore: agent not found")
	}
	return nil
}

func (s *PostgresStore) GetAgent(ctx context.Context, tenantID, agentID string) (*Agent, error) {
	var a Agent
	var status string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, domain, name, description, status, created_at, updated_at
		 FROM agents WHERE id = $1 AND tenant_id = $2`,
		agentID, tenantID).Scan(
		&a.ID, &a.TenantID, &a.Domain, &a.Name, &a.Description,
		&status, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("keystore: agent not found")
	}
	if err != nil {
		return nil, fmt.Errorf("keystore: get agent: %w", err)
	}
	a.Status = AgentStatus(status)
	return &a, nil
}

func (s *PostgresStore) GetAgentByDomain(ctx context.Context, domain string) (*Agent, error) {
	var a Agent
	var status string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, domain, name, description, status, created_at, updated_at
		 FROM agents WHERE domain = $1`,
		domain).Scan(
		&a.ID, &a.TenantID, &a.Domain, &a.Name, &a.Description,
		&status, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("keystore: agent not found for domain")
	}
	if err != nil {
		return nil, fmt.Errorf("keystore: get agent by domain: %w", err)
	}
	a.Status = AgentStatus(status)
	return &a, nil
}

func (s *PostgresStore) ListAgents(ctx context.Context, tenantID string) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tenant_id, domain, name, description, status, created_at, updated_at
		 FROM agents WHERE tenant_id = $1 ORDER BY created_at`,
		tenantID)
	if err != nil {
		return nil, fmt.Errorf("keystore: list agents: %w", err)
	}
	defer rows.Close()

	var agents []Agent
	for rows.Next() {
		var a Agent
		var status string
		if err := rows.Scan(&a.ID, &a.TenantID, &a.Domain, &a.Name, &a.Description,
			&status, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("keystore: scan agent: %w", err)
		}
		a.Status = AgentStatus(status)
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

func (s *PostgresStore) UpdateAgentStatus(ctx context.Context, tenantID, agentID string, status AgentStatus) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE agents SET status = $1, updated_at = now()
		 WHERE id = $2 AND tenant_id = $3`,
		string(status), agentID, tenantID)
	if err != nil {
		return fmt.Errorf("keystore: update status: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("keystore: agent not found")
	}
	return nil
}

func (s *PostgresStore) StoreKey(ctx context.Context, key StoredKey) error {
	pubJSON, err := json.Marshal(key.PublicKey)
	if err != nil {
		return fmt.Errorf("keystore: marshal public key: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO keys (kid, agent_id, tenant_id, public_key, not_before, expires_at, directory_sig, directory_input, active)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true)`,
		key.KID, key.AgentID, key.TenantID, pubJSON,
		key.NotBefore, key.ExpiresAt, key.DirectorySig, key.DirectoryInput)
	if err != nil {
		return fmt.Errorf("keystore: store key: %w", err)
	}
	return nil
}

func (s *PostgresStore) GetKey(ctx context.Context, kid string) (*StoredKey, error) {
	var k StoredKey
	var pubJSON []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT kid, agent_id, tenant_id, public_key, not_before, expires_at,
		        directory_sig, directory_input, active, created_at
		 FROM keys WHERE kid = $1`,
		kid).Scan(&k.KID, &k.AgentID, &k.TenantID, &pubJSON,
		&k.NotBefore, &k.ExpiresAt, &k.DirectorySig, &k.DirectoryInput,
		&k.Active, &k.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("keystore: key not found")
	}
	if err != nil {
		return nil, fmt.Errorf("keystore: get key: %w", err)
	}
	if err := json.Unmarshal(pubJSON, &k.PublicKey); err != nil {
		return nil, fmt.Errorf("keystore: unmarshal key: %w", err)
	}
	return &k, nil
}

func (s *PostgresStore) GetActiveKeys(ctx context.Context, agentID string) ([]StoredKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT kid, agent_id, tenant_id, public_key, not_before, expires_at,
		        directory_sig, directory_input, active, created_at
		 FROM keys
		 WHERE agent_id = $1 AND active = true AND expires_at > now()
		 ORDER BY created_at`,
		agentID)
	if err != nil {
		return nil, fmt.Errorf("keystore: get active keys: %w", err)
	}
	defer rows.Close()
	return scanKeys(rows)
}

func (s *PostgresStore) GetKeysByTenant(ctx context.Context, tenantID string) ([]StoredKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT kid, agent_id, tenant_id, public_key, not_before, expires_at,
		        directory_sig, directory_input, active, created_at
		 FROM keys
		 WHERE tenant_id = $1 AND active = true
		 ORDER BY created_at`,
		tenantID)
	if err != nil {
		return nil, fmt.Errorf("keystore: get keys by tenant: %w", err)
	}
	defer rows.Close()
	return scanKeys(rows)
}

func (s *PostgresStore) RevokeKey(ctx context.Context, kid string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE keys SET active = false WHERE kid = $1`, kid)
	if err != nil {
		return fmt.Errorf("keystore: revoke key: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("keystore: key not found")
	}
	return nil
}

func (s *PostgresStore) LookupKeyByKID(ctx context.Context, kid string) (*StoredKey, error) {
	var k StoredKey
	var pubJSON []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT kid, agent_id, tenant_id, public_key, not_before, expires_at,
		        directory_sig, directory_input, active, created_at
		 FROM keys
		 WHERE kid = $1 AND active = true
		   AND not_before <= now() AND expires_at > now()`,
		kid).Scan(&k.KID, &k.AgentID, &k.TenantID, &pubJSON,
		&k.NotBefore, &k.ExpiresAt, &k.DirectorySig, &k.DirectoryInput,
		&k.Active, &k.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("keystore: lookup key: %w", err)
	}
	if err := json.Unmarshal(pubJSON, &k.PublicKey); err != nil {
		return nil, fmt.Errorf("keystore: unmarshal key: %w", err)
	}
	return &k, nil
}

func scanKeys(rows *sql.Rows) ([]StoredKey, error) {
	var keys []StoredKey
	for rows.Next() {
		var k StoredKey
		var pubJSON []byte
		if err := rows.Scan(&k.KID, &k.AgentID, &k.TenantID, &pubJSON,
			&k.NotBefore, &k.ExpiresAt, &k.DirectorySig, &k.DirectoryInput,
			&k.Active, &k.CreatedAt); err != nil {
			return nil, fmt.Errorf("keystore: scan key: %w", err)
		}
		if err := json.Unmarshal(pubJSON, &k.PublicKey); err != nil {
			return nil, fmt.Errorf("keystore: unmarshal key: %w", err)
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// Ensure PostgresStore implements Store.
var _ Store = (*PostgresStore)(nil)
