package keysource

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/calvernaz/wba/pkg/keystore"
)

// keyProvenance tracks the sync state of a single key from a specific source.
type keyProvenance struct {
	SourceName  string
	TenantID    string
	AgentID     string
	KID         string
	LastSeenGen int64 // generation when last seen
	FirstMissGen int64 // generation when first missed (0 = not missing)
}

// SyncerOption configures the Syncer.
type SyncerOption func(*Syncer)

// WithInterval sets the sync interval (default 5m).
func WithInterval(d time.Duration) SyncerOption {
	return func(s *Syncer) { s.interval = d }
}

// WithGracePeriod sets how many consecutive missed generations before revoking (default 3).
func WithGracePeriod(n int64) SyncerOption {
	return func(s *Syncer) { s.gracePeriod = n }
}

// WithSyncLogger sets the logger.
func WithSyncLogger(l *slog.Logger) SyncerOption {
	return func(s *Syncer) { s.logger = l }
}

// Syncer periodically pulls keys from KeySources and writes them to a keystore.Store.
// It tracks provenance per source so that keys missing from a source are revoked
// only after a configurable grace period of consecutive misses.
type Syncer struct {
	store      keystore.Store
	sources    []KeySource
	interval   time.Duration
	gracePeriod int64
	logger     *slog.Logger

	mu         sync.Mutex
	provenance map[string]*keyProvenance // "source:kid" → provenance
	generation map[string]int64          // source name → current generation
	syncing    sync.Mutex                // prevents overlapping SyncOnce calls
}

// NewSyncer creates a new Syncer that writes into the given store.
func NewSyncer(store keystore.Store, opts ...SyncerOption) *Syncer {
	s := &Syncer{
		store:       store,
		interval:    5 * time.Minute,
		gracePeriod: 3,
		logger:      slog.Default(),
		provenance:  make(map[string]*keyProvenance),
		generation:  make(map[string]int64),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// AddSource registers a KeySource with the syncer.
func (s *Syncer) AddSource(src KeySource) {
	s.sources = append(s.sources, src)
}

// Start runs the sync loop in the background. It blocks until ctx is cancelled.
func (s *Syncer) Start(ctx context.Context) {
	s.logger.Info("keysource syncer starting", "interval", s.interval, "sources", len(s.sources))

	// Initial sync
	if err := s.SyncOnce(ctx); err != nil {
		s.logger.Error("initial sync failed", "error", err)
	}

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("keysource syncer stopping")
			return
		case <-ticker.C:
			if err := s.SyncOnce(ctx); err != nil {
				s.logger.Error("sync cycle failed", "error", err)
			}
		}
	}
}

// SyncOnce performs a single sync cycle across all sources.
// It is safe to call concurrently — overlapping calls are skipped.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if !s.syncing.TryLock() {
		s.logger.Debug("skipping overlapping sync cycle")
		return nil
	}
	defer s.syncing.Unlock()

	var errs []error
	for _, src := range s.sources {
		if err := s.syncSource(ctx, src); err != nil {
			s.logger.Error("source sync failed", "source", src.Name(), "error", err)
			errs = append(errs, fmt.Errorf("source %q: %w", src.Name(), err))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("keysource: %d source(s) failed", len(errs))
	}
	return nil
}

// syncSource syncs a single source: fetch keys, upsert agents/keys, handle revocation.
func (s *Syncer) syncSource(ctx context.Context, src KeySource) error {
	entries, err := src.FetchKeys(ctx)
	if err != nil {
		// On fetch failure, do NOT advance generation — no revocations on partial failure
		return fmt.Errorf("fetch: %w", err)
	}

	s.mu.Lock()
	gen := s.generation[src.Name()] + 1
	s.generation[src.Name()] = gen
	s.mu.Unlock()

	sourceName := src.Name()
	seenKIDs := make(map[string]bool)

	var created, updated, skipped int

	for _, entry := range entries {
		sanitized, kid, err := SanitizeKey(entry.PublicKey)
		if err != nil {
			s.logger.Warn("skipping invalid key from source",
				"source", sourceName, "agent", entry.AgentID, "error", err)
			skipped++
			continue
		}

		seenKIDs[kid] = true
		provKey := sourceName + ":" + kid

		// Ensure agent exists
		agentID := fmt.Sprintf("%s:%s:%s", sourceName, entry.TenantID, entry.AgentID)
		if err := s.ensureAgent(ctx, keystore.Agent{
			ID:       agentID,
			TenantID: entry.TenantID,
			Domain:   entry.Domain,
			Name:     entry.AgentName,
			Status:   keystore.StatusActive,
		}); err != nil {
			s.logger.Error("failed to ensure agent", "source", sourceName,
				"agent_id", agentID, "error", err)
			continue
		}

		// Store key if new
		existing, err := s.store.GetKey(ctx, kid)
		if err != nil || existing == nil {
			storedKey := keystore.StoredKey{
				KID:       kid,
				AgentID:   agentID,
				TenantID:  entry.TenantID,
				PublicKey: sanitized,
				NotBefore: entry.NotBefore,
				ExpiresAt: entry.ExpiresAt,
				Active:    true,
			}
			if err := s.store.StoreKey(ctx, storedKey); err != nil {
				s.logger.Warn("failed to store key (may already exist)",
					"source", sourceName, "kid", kid, "error", err)
			} else {
				created++
			}
		} else {
			updated++
		}

		// Update provenance
		s.mu.Lock()
		s.provenance[provKey] = &keyProvenance{
			SourceName:   sourceName,
			TenantID:     entry.TenantID,
			AgentID:      agentID,
			KID:          kid,
			LastSeenGen:  gen,
			FirstMissGen: 0, // clear miss counter
		}
		s.mu.Unlock()
	}

	// Handle revocations: keys previously seen from this source but now absent
	s.mu.Lock()
	var toRevoke []string
	for provKey, prov := range s.provenance {
		if prov.SourceName != sourceName {
			continue
		}
		if seenKIDs[prov.KID] {
			continue
		}
		// Key is missing from this source
		if prov.FirstMissGen == 0 {
			prov.FirstMissGen = gen
		}
		if gen-prov.FirstMissGen >= s.gracePeriod {
			toRevoke = append(toRevoke, prov.KID)
			delete(s.provenance, provKey)
		}
	}
	s.mu.Unlock()

	for _, kid := range toRevoke {
		if err := s.store.RevokeKey(ctx, kid); err != nil {
			s.logger.Warn("failed to revoke missing key", "source", sourceName, "kid", kid, "error", err)
		} else {
			s.logger.Info("revoked key missing from source", "source", sourceName, "kid", kid,
				"grace_gens", s.gracePeriod)
		}
	}

	s.logger.Info("sync cycle complete",
		"source", sourceName,
		"generation", gen,
		"keys_fetched", len(entries),
		"created", created,
		"existing", updated,
		"skipped", skipped,
		"revoked", len(toRevoke),
	)

	return nil
}

// ensureAgent creates the agent if it doesn't exist. It does not update existing agents.
func (s *Syncer) ensureAgent(ctx context.Context, agent keystore.Agent) error {
	existing, err := s.store.GetAgent(ctx, agent.TenantID, agent.ID)
	if err == nil && existing != nil {
		return nil // already exists
	}
	// Try to create — may race with another goroutine, which is fine
	if err := s.store.CreateAgent(ctx, agent); err != nil {
		// Check if it was created by another goroutine
		if _, err2 := s.store.GetAgent(ctx, agent.TenantID, agent.ID); err2 == nil {
			return nil
		}
		return fmt.Errorf("create agent %q: %w", agent.ID, err)
	}
	return nil
}

// Provenance returns the current provenance state for testing/debugging.
func (s *Syncer) Provenance() map[string]*keyProvenance {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]*keyProvenance, len(s.provenance))
	for k, v := range s.provenance {
		vc := *v
		cp[k] = &vc
	}
	return cp
}

// Generation returns the current generation for a source.
func (s *Syncer) Generation(sourceName string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation[sourceName]
}
