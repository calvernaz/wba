package nonce

import (
	"context"
	"testing"
)

func TestNonePolicy(t *testing.T) {
	p := NonePolicy{}
	if err := p.Validate(context.Background(), "", 0, 0); err != nil {
		t.Errorf("NonePolicy should accept empty nonce: %v", err)
	}
	if err := p.Validate(context.Background(), "abc", 0, 0); err != nil {
		t.Errorf("NonePolicy should accept any nonce: %v", err)
	}
}

func TestRequiredPolicy(t *testing.T) {
	p := RequiredPolicy{}
	if err := p.Validate(context.Background(), "", 0, 0); err == nil {
		t.Error("RequiredPolicy should reject empty nonce")
	}
	if err := p.Validate(context.Background(), "abc123", 0, 0); err != nil {
		t.Errorf("RequiredPolicy should accept non-empty nonce: %v", err)
	}
}

func TestTimeWindowPolicy_Uniqueness(t *testing.T) {
	p := NewTimeWindowPolicy()
	ctx := context.Background()

	// First use should succeed
	if err := p.Validate(ctx, "nonce-1", 0, 9999999999); err != nil {
		t.Fatalf("first use should succeed: %v", err)
	}

	// Duplicate should fail
	if err := p.Validate(ctx, "nonce-1", 0, 9999999999); err == nil {
		t.Error("duplicate nonce should be rejected")
	}

	// Different nonce should succeed
	if err := p.Validate(ctx, "nonce-2", 0, 9999999999); err != nil {
		t.Errorf("different nonce should succeed: %v", err)
	}
}

func TestTimeWindowPolicy_RequiresNonce(t *testing.T) {
	p := NewTimeWindowPolicy()
	if err := p.Validate(context.Background(), "", 0, 0); err == nil {
		t.Error("TimeWindowPolicy should reject empty nonce")
	}
}
