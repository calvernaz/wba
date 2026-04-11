// Package nonce provides configurable nonce validation policies
// for WBA signature verification.
package nonce

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Policy defines how nonces are validated.
type Policy interface {
	// Validate checks if a nonce is acceptable.
	// Returns nil if valid, error if rejected.
	Validate(ctx context.Context, nonce string, created, expires int64) error
}

// NonePolicy accepts any nonce (or no nonce).
type NonePolicy struct{}

func (NonePolicy) Validate(_ context.Context, _ string, _, _ int64) error {
	return nil
}

// RequiredPolicy requires a nonce to be present but doesn't check uniqueness.
type RequiredPolicy struct{}

func (RequiredPolicy) Validate(_ context.Context, nonce string, _, _ int64) error {
	if nonce == "" {
		return errors.New("nonce: nonce is required")
	}
	return nil
}

// TimeWindowPolicy requires a nonce and ensures it hasn't been seen
// within the signature's validity window. Uses a local cache with TTL-based eviction.
type TimeWindowPolicy struct {
	mu    sync.Mutex
	seen  map[string]int64 // nonce → expires timestamp
	maxAge time.Duration
}

// NewTimeWindowPolicy creates a policy that rejects duplicate nonces
// within their validity window.
func NewTimeWindowPolicy() *TimeWindowPolicy {
	p := &TimeWindowPolicy{
		seen:   make(map[string]int64),
		maxAge: 24 * time.Hour,
	}
	go p.cleanupLoop()
	return p
}

func (p *TimeWindowPolicy) Validate(_ context.Context, nonce string, _, expires int64) error {
	if nonce == "" {
		return errors.New("nonce: nonce is required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.seen[nonce]; exists {
		return errors.New("nonce: duplicate nonce rejected")
	}

	if expires == 0 {
		expires = time.Now().Add(time.Hour).Unix()
	}
	p.seen[nonce] = expires
	return nil
}

func (p *TimeWindowPolicy) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		p.cleanup()
	}
}

func (p *TimeWindowPolicy) cleanup() {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now().Unix()
	for nonce, expires := range p.seen {
		if now > expires {
			delete(p.seen, nonce)
		}
	}
}
