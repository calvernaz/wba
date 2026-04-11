package file

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/calvernaz/wba/pkg/jwkutil"
)

func writeJWKS(t *testing.T, path string, keys ...jwkutil.JWK) {
	t.Helper()
	data, err := json.Marshal(jwkutil.JWKS{Keys: keys})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func writeMeta(t *testing.T, path, domain, name string) {
	t.Helper()
	data, _ := json.Marshal(agentMeta{Domain: domain, Name: name})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write meta: %v", err)
	}
}

func TestSource_FetchKeys_Basic(t *testing.T) {
	root := t.TempDir()
	pub, _, _ := jwkutil.GenerateEd25519()

	writeJWKS(t, filepath.Join(root, "tenant-1", "bot1.json"), pub)
	writeMeta(t, filepath.Join(root, "tenant-1", "bot1.meta.json"), "bot1.example.com", "Bot One")

	src := NewSource(root)
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	e := entries[0]
	if e.TenantID != "tenant-1" {
		t.Errorf("TenantID = %q, want tenant-1", e.TenantID)
	}
	if e.AgentID != "bot1" {
		t.Errorf("AgentID = %q, want bot1", e.AgentID)
	}
	if e.Domain != "bot1.example.com" {
		t.Errorf("Domain = %q, want bot1.example.com", e.Domain)
	}
	if e.AgentName != "Bot One" {
		t.Errorf("AgentName = %q, want Bot One", e.AgentName)
	}
}

func TestSource_FetchKeys_NoMeta(t *testing.T) {
	root := t.TempDir()
	pub, _, _ := jwkutil.GenerateEd25519()
	writeJWKS(t, filepath.Join(root, "t1", "mybot.json"), pub)

	src := NewSource(root)
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].AgentName != "mybot" {
		t.Errorf("AgentName should default to agent-id: got %q", entries[0].AgentName)
	}
}

func TestSource_FetchKeys_MultipleTenants(t *testing.T) {
	root := t.TempDir()
	pub1, _, _ := jwkutil.GenerateEd25519()
	pub2, _, _ := jwkutil.GenerateEd25519()

	writeJWKS(t, filepath.Join(root, "t1", "bot1.json"), pub1)
	writeJWKS(t, filepath.Join(root, "t2", "bot2.json"), pub2)

	src := NewSource(root)
	entries, _ := src.FetchKeys(context.Background())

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

func TestSource_FetchKeys_MultipleKeys(t *testing.T) {
	root := t.TempDir()
	pub1, _, _ := jwkutil.GenerateEd25519()
	pub2, _, _ := jwkutil.GenerateEd25519()
	writeJWKS(t, filepath.Join(root, "t1", "bot1.json"), pub1, pub2)

	src := NewSource(root)
	entries, _ := src.FetchKeys(context.Background())

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for 2 keys, got %d", len(entries))
	}
}

func TestSource_FetchKeys_SkipsMetaFiles(t *testing.T) {
	root := t.TempDir()
	pub, _, _ := jwkutil.GenerateEd25519()
	writeJWKS(t, filepath.Join(root, "t1", "bot1.json"), pub)
	writeMeta(t, filepath.Join(root, "t1", "bot1.meta.json"), "d", "n")

	src := NewSource(root)
	entries, _ := src.FetchKeys(context.Background())

	// Should only have entries from bot1.json, not bot1.meta.json
	if len(entries) != 1 {
		t.Errorf("expected 1 entry (meta file should be skipped), got %d", len(entries))
	}
}

func TestSource_FetchKeys_InvalidJWKS(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "t1"), 0o755)
	os.WriteFile(filepath.Join(root, "t1", "bad.json"), []byte("not json"), 0o644)

	src := NewSource(root)
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys should not fail entirely: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries for invalid JWKS, got %d", len(entries))
	}
}

func TestSource_FetchKeys_EmptyDir(t *testing.T) {
	root := t.TempDir()

	src := NewSource(root)
	entries, err := src.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries for empty dir, got %d", len(entries))
	}
}

func TestSource_Name(t *testing.T) {
	src := NewSource("/tmp/keys")
	if src.Name() != "file:/tmp/keys" {
		t.Errorf("Name = %q, want file:/tmp/keys", src.Name())
	}
}
