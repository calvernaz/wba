// Package file implements a KeySource that reads JWKS files from a directory.
//
// Convention:
//   - Directory structure: <root>/<tenant>/<agent-id>.json
//   - Each .json file contains JWKS: {"keys": [...]}
//   - Optional metadata: <root>/<tenant>/<agent-id>.meta.json with {"domain":"...","name":"..."}
//
// This source is intended for development, testing, and on-premise deployments
// where keys are distributed via shared filesystems.
package file

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keysource"
)

// agentMeta is optional metadata read from <agent>.meta.json.
type agentMeta struct {
	Domain string `json:"domain"`
	Name   string `json:"name"`
}

// SourceOption configures the file source.
type SourceOption func(*Source)

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) SourceOption {
	return func(s *Source) { s.logger = l }
}

// WithDefaultExpiry sets the default key expiry.
func WithDefaultExpiry(d time.Duration) SourceOption {
	return func(s *Source) { s.defaultExpiry = d }
}

// Source is a KeySource that reads JWKS from a directory tree.
type Source struct {
	root          string
	sourceName    string
	logger        *slog.Logger
	defaultExpiry time.Duration
}

// NewSource creates a file-based key source rooted at the given directory.
func NewSource(root string, opts ...SourceOption) *Source {
	s := &Source{
		root:          root,
		sourceName:    "file:" + root,
		logger:        slog.Default(),
		defaultExpiry: 365 * 24 * time.Hour,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Source) Name() string {
	return s.sourceName
}

// FetchKeys walks the directory tree and reads all JWKS files.
func (s *Source) FetchKeys(_ context.Context) ([]keysource.KeyEntry, error) {
	tenantDirs, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("file: read root %q: %w", s.root, err)
	}

	var entries []keysource.KeyEntry

	for _, td := range tenantDirs {
		if !td.IsDir() {
			continue
		}
		tenantID := td.Name()
		tenantPath := filepath.Join(s.root, tenantID)

		files, err := os.ReadDir(tenantPath)
		if err != nil {
			s.logger.Warn("failed to read tenant dir", "tenant", tenantID, "error", err)
			continue
		}

		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") || strings.HasSuffix(f.Name(), ".meta.json") {
				continue
			}

			agentID := strings.TrimSuffix(f.Name(), ".json")
			jwksPath := filepath.Join(tenantPath, f.Name())

			agentEntries, err := s.readAgentKeys(tenantID, agentID, jwksPath)
			if err != nil {
				s.logger.Warn("failed to read agent keys", "tenant", tenantID,
					"agent", agentID, "error", err)
				continue
			}
			entries = append(entries, agentEntries...)
		}
	}

	return entries, nil
}

func (s *Source) readAgentKeys(tenantID, agentID, jwksPath string) ([]keysource.KeyEntry, error) {
	data, err := os.ReadFile(jwksPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", jwksPath, err)
	}

	var jwks jwkutil.JWKS
	if err := json.Unmarshal(data, &jwks); err != nil {
		return nil, fmt.Errorf("parse JWKS %s: %w", jwksPath, err)
	}

	// Read optional metadata
	meta := agentMeta{Name: agentID}
	metaPath := strings.TrimSuffix(jwksPath, ".json") + ".meta.json"
	if metaData, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(metaData, &meta)
	}

	now := time.Now()
	var entries []keysource.KeyEntry
	for _, key := range jwks.Keys {
		entry := keysource.KeyEntry{
			AgentID:   agentID,
			Domain:    meta.Domain,
			TenantID:  tenantID,
			AgentName: meta.Name,
			PublicKey: key,
			NotBefore: now,
			ExpiresAt: now.Add(s.defaultExpiry),
		}

		if key.NBF != 0 {
			entry.NotBefore = time.Unix(key.NBF, 0)
		}
		if key.EXP != 0 {
			entry.ExpiresAt = time.Unix(key.EXP, 0)
		}

		entries = append(entries, entry)
	}

	return entries, nil
}

// Verify Source implements keysource.KeySource at compile time.
var _ keysource.KeySource = (*Source)(nil)
