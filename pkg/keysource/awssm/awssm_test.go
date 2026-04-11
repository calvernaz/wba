package awssm

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

// mockSMClient implements SecretsManagerAPI for testing.
type mockSMClient struct {
	secrets map[string]mockSecret
}

type mockSecret struct {
	entry SecretListEntry
	value string
}

func newMockClient() *mockSMClient {
	return &mockSMClient{secrets: make(map[string]mockSecret)}
}

func (m *mockSMClient) addSecret(name, arn, value string, tags []Tag) {
	m.secrets[name] = mockSecret{
		entry: SecretListEntry{ARN: arn, Name: name, Tags: tags},
		value: value,
	}
}

func (m *mockSMClient) ListSecrets(_ context.Context, input *ListSecretsInput) (*ListSecretsOutput, error) {
	prefix := ""
	for _, f := range input.Filters {
		if f.Key == "name" && len(f.Values) > 0 {
			prefix = f.Values[0]
		}
	}

	var entries []SecretListEntry
	for name, s := range m.secrets {
		if prefix != "" && len(name) >= len(prefix) && name[:len(prefix)] == prefix {
			entries = append(entries, s.entry)
		}
	}
	return &ListSecretsOutput{SecretList: entries}, nil
}

func (m *mockSMClient) GetSecretValue(_ context.Context, input *GetSecretValueInput) (*GetSecretValueOutput, error) {
	for _, s := range m.secrets {
		if s.entry.ARN == input.SecretId {
			return &GetSecretValueOutput{
				SecretString: s.value,
				Name:         s.entry.Name,
				ARN:          s.entry.ARN,
			}, nil
		}
	}
	return nil, fmt.Errorf("secret not found: %s", input.SecretId)
}

func jwksJSON(keys ...jwkutil.JWK) string {
	jwks := jwkutil.JWKS{Keys: keys}
	b, _ := json.Marshal(jwks)
	return string(b)
}

func TestSource_FetchKeys_Basic(t *testing.T) {
	pub, _, _ := jwkutil.GenerateEd25519()
	client := newMockClient()
	client.addSecret("wba/acme/crawler-bot", "arn:1", jwksJSON(pub), []Tag{
		{Key: "wba:domain", Value: "crawler.acme.com"},
		{Key: "wba:agent-name", Value: "ACME Crawler"},
	})

	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	e := entries[0]
	if e.TenantID != "acme" {
		t.Errorf("TenantID = %q, want acme", e.TenantID)
	}
	if e.AgentID != "crawler-bot" {
		t.Errorf("AgentID = %q, want crawler-bot", e.AgentID)
	}
	if e.Domain != "crawler.acme.com" {
		t.Errorf("Domain = %q, want crawler.acme.com", e.Domain)
	}
	if e.AgentName != "ACME Crawler" {
		t.Errorf("AgentName = %q, want ACME Crawler", e.AgentName)
	}
}

func TestSource_FetchKeys_MultipleKeysInSecret(t *testing.T) {
	pub1, _, _ := jwkutil.GenerateEd25519()
	pub2, _, _ := jwkutil.GenerateEd25519()

	client := newMockClient()
	client.addSecret("wba/t1/bot1", "arn:1", jwksJSON(pub1, pub2), []Tag{
		{Key: "wba:domain", Value: "bot1.com"},
	})

	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for 2 keys, got %d", len(entries))
	}
}

func TestSource_FetchKeys_MultipleTenants(t *testing.T) {
	pub1, _, _ := jwkutil.GenerateEd25519()
	pub2, _, _ := jwkutil.GenerateEd25519()

	client := newMockClient()
	client.addSecret("wba/t1/bot1", "arn:1", jwksJSON(pub1), []Tag{
		{Key: "wba:domain", Value: "bot1.t1.com"},
	})
	client.addSecret("wba/t2/bot1", "arn:2", jwksJSON(pub2), []Tag{
		{Key: "wba:domain", Value: "bot1.t2.com"},
	})

	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	tenants := map[string]bool{}
	for _, e := range entries {
		tenants[e.TenantID] = true
	}
	if !tenants["t1"] || !tenants["t2"] {
		t.Errorf("expected tenants t1 and t2, got %v", tenants)
	}
}

func TestSource_FetchKeys_InvalidJWKS(t *testing.T) {
	client := newMockClient()
	client.addSecret("wba/t1/bad-bot", "arn:1", "not json", []Tag{})

	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys should not fail entirely: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries for invalid JWKS, got %d", len(entries))
	}
}

func TestSource_FetchKeys_InvalidSecretName(t *testing.T) {
	client := newMockClient()
	// Missing agent-id segment
	client.addSecret("wba/t1", "arn:1", `{"keys":[]}`, []Tag{})

	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries for malformed name, got %d", len(entries))
	}
}

func TestSource_FetchKeys_Empty(t *testing.T) {
	client := newMockClient()
	src := NewSource(client, "wba/")
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(entries))
	}
}

func TestSource_FetchKeys_DefaultAgentName(t *testing.T) {
	pub, _, _ := jwkutil.GenerateEd25519()
	client := newMockClient()
	client.addSecret("wba/t1/my-bot", "arn:1", jwksJSON(pub), []Tag{
		{Key: "wba:domain", Value: "my-bot.com"},
		// no wba:agent-name tag
	})

	src := NewSource(client, "wba/")
	entries, _ := src.FetchKeys(context.Background())
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].AgentName != "my-bot" {
		t.Errorf("AgentName should default to agent-id: got %q", entries[0].AgentName)
	}
}

func TestSource_Name(t *testing.T) {
	client := newMockClient()
	src := NewSource(client, "wba/")
	if src.Name() != "awssm:wba/" {
		t.Errorf("Name = %q, want awssm:wba/", src.Name())
	}
}

func TestSource_ParseSecretName(t *testing.T) {
	src := &Source{prefix: "wba/"}

	tests := []struct {
		name          string
		wantTenant    string
		wantAgent     string
		wantOK        bool
	}{
		{"wba/acme/bot1", "acme", "bot1", true},
		{"wba/my-org/my-agent", "my-org", "my-agent", true},
		{"wba/t1", "", "", false},        // missing agent
		{"wba/", "", "", false},          // missing both
		{"other/t1/bot1", "", "", false}, // wrong prefix
		{"wba//bot1", "", "", false},     // empty tenant
		{"wba/t1/", "", "", false},       // empty agent
	}

	for _, tt := range tests {
		tenant, agent, ok := src.parseSecretName(tt.name)
		if ok != tt.wantOK || tenant != tt.wantTenant || agent != tt.wantAgent {
			t.Errorf("parseSecretName(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tt.name, tenant, agent, ok, tt.wantTenant, tt.wantAgent, tt.wantOK)
		}
	}
}
