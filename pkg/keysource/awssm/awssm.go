// Package awssm implements a KeySource backed by AWS Secrets Manager.
//
// Convention:
//   - Secrets are named: <prefix><tenant>/<agent-id>  (e.g., "wba/acme/crawler-bot")
//   - Secret value is JWKS JSON: {"keys": [...]}
//   - Tags provide metadata:
//   - "wba:domain" = agent domain (e.g., "crawler-bot.acme.com")
//   - "wba:agent-name" = human-readable name (optional, defaults to agent-id)
package awssm

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/calvernaz/wba/pkg/jwkutil"
	"github.com/calvernaz/wba/pkg/keysource"
)

// SecretsManagerAPI is the subset of the AWS Secrets Manager client needed by this source.
// This interface allows testing without the real AWS SDK.
type SecretsManagerAPI interface {
	ListSecrets(ctx context.Context, input *ListSecretsInput) (*ListSecretsOutput, error)
	GetSecretValue(ctx context.Context, input *GetSecretValueInput) (*GetSecretValueOutput, error)
}

// ListSecretsInput mirrors the AWS SDK input for listing secrets.
type ListSecretsInput struct {
	Filters   []Filter
	MaxResults int32
	NextToken *string
}

// Filter mirrors an AWS Secrets Manager filter.
type Filter struct {
	Key    string
	Values []string
}

// ListSecretsOutput mirrors the AWS SDK output for listing secrets.
type ListSecretsOutput struct {
	SecretList []SecretListEntry
	NextToken  *string
}

// SecretListEntry mirrors an AWS secret list entry.
type SecretListEntry struct {
	ARN  string
	Name string
	Tags []Tag
}

// Tag mirrors an AWS resource tag.
type Tag struct {
	Key   string
	Value string
}

// GetSecretValueInput mirrors the AWS SDK input for getting a secret value.
type GetSecretValueInput struct {
	SecretId string
}

// GetSecretValueOutput mirrors the AWS SDK output for getting a secret value.
type GetSecretValueOutput struct {
	SecretString string
	Name         string
	ARN          string
}

// SourceOption configures the AWS SM source.
type SourceOption func(*Source)

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) SourceOption {
	return func(s *Source) { s.logger = l }
}

// WithDefaultExpiry sets the default key expiry for keys that don't specify one.
func WithDefaultExpiry(d time.Duration) SourceOption {
	return func(s *Source) { s.defaultExpiry = d }
}

// Source is a KeySource that reads JWKS from AWS Secrets Manager.
type Source struct {
	client        SecretsManagerAPI
	prefix        string // e.g., "wba/"
	sourceName    string
	logger        *slog.Logger
	defaultExpiry time.Duration
}

// NewSource creates a new AWS Secrets Manager key source.
// prefix is the Secrets Manager name prefix (e.g., "wba/").
func NewSource(client SecretsManagerAPI, prefix string, opts ...SourceOption) *Source {
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	s := &Source{
		client:        client,
		prefix:        prefix,
		sourceName:    "awssm:" + prefix,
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

// FetchKeys lists all secrets under the configured prefix, fetches their values,
// parses JWKS, and returns KeyEntries.
func (s *Source) FetchKeys(ctx context.Context) ([]keysource.KeyEntry, error) {
	secrets, err := s.listAllSecrets(ctx)
	if err != nil {
		return nil, fmt.Errorf("awssm: list secrets: %w", err)
	}

	var entries []keysource.KeyEntry
	for _, secret := range secrets {
		tenant, agentID, ok := s.parseSecretName(secret.Name)
		if !ok {
			s.logger.Warn("skipping secret with invalid name", "name", secret.Name, "prefix", s.prefix)
			continue
		}

		val, err := s.client.GetSecretValue(ctx, &GetSecretValueInput{SecretId: secret.ARN})
		if err != nil {
			s.logger.Error("failed to get secret value", "name", secret.Name, "error", err)
			continue
		}

		var jwks jwkutil.JWKS
		if err := json.Unmarshal([]byte(val.SecretString), &jwks); err != nil {
			s.logger.Warn("skipping secret with invalid JWKS", "name", secret.Name, "error", err)
			continue
		}

		domain := tagValue(secret.Tags, "wba:domain")
		agentName := tagValue(secret.Tags, "wba:agent-name")
		if agentName == "" {
			agentName = agentID
		}

		now := time.Now()
		for _, key := range jwks.Keys {
			entry := keysource.KeyEntry{
				AgentID:   agentID,
				Domain:    domain,
				TenantID:  tenant,
				AgentName: agentName,
				PublicKey: key,
				NotBefore: now,
				ExpiresAt: now.Add(s.defaultExpiry),
			}

			// Use NBF/EXP from JWK if present
			if key.NBF != 0 {
				entry.NotBefore = time.Unix(key.NBF, 0)
			}
			if key.EXP != 0 {
				entry.ExpiresAt = time.Unix(key.EXP, 0)
			}

			entries = append(entries, entry)
		}
	}

	return entries, nil
}

// listAllSecrets pages through all secrets matching the prefix.
func (s *Source) listAllSecrets(ctx context.Context) ([]SecretListEntry, error) {
	var all []SecretListEntry
	var nextToken *string

	for {
		out, err := s.client.ListSecrets(ctx, &ListSecretsInput{
			Filters: []Filter{{
				Key:    "name",
				Values: []string{s.prefix},
			}},
			MaxResults: 100,
			NextToken:  nextToken,
		})
		if err != nil {
			return nil, err
		}

		all = append(all, out.SecretList...)

		if out.NextToken == nil {
			break
		}
		nextToken = out.NextToken
	}

	return all, nil
}

// parseSecretName extracts tenant and agent-id from a secret name.
// Expected format: <prefix><tenant>/<agent-id>
func (s *Source) parseSecretName(name string) (tenant, agentID string, ok bool) {
	if !strings.HasPrefix(name, s.prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(name, s.prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func tagValue(tags []Tag, key string) string {
	for _, t := range tags {
		if t.Key == key {
			return t.Value
		}
	}
	return ""
}

// Verify Source implements keysource.KeySource at compile time.
var _ keysource.KeySource = (*Source)(nil)
