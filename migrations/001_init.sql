CREATE TABLE IF NOT EXISTS agents (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    domain      TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_agents_tenant ON agents(tenant_id);
CREATE INDEX idx_agents_domain ON agents(domain);

CREATE TABLE IF NOT EXISTS keys (
    kid           TEXT PRIMARY KEY,
    agent_id      TEXT NOT NULL REFERENCES agents(id),
    tenant_id     TEXT NOT NULL,
    public_key    JSONB NOT NULL,
    not_before    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    directory_sig BYTEA,
    directory_input TEXT,
    active        BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_keys_agent ON keys(agent_id);
CREATE INDEX idx_keys_tenant ON keys(tenant_id);
CREATE INDEX idx_keys_active ON keys(active) WHERE active = true;
