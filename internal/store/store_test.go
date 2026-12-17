package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/otel"
)

func TestNewPoolConfigNeonBounds(t *testing.T) {
	cfg, err := NewPoolConfig("postgres://user:pass@localhost:5432/actguard?sslmode=disable")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MaxConns != 10 {
		t.Fatalf("expected MaxConns=10, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Fatalf("expected MinConns=0, got %d", cfg.MinConns)
	}
	if cfg.MaxConnIdleTime != 30*time.Second {
		t.Fatalf("expected MaxConnIdleTime=30s, got %v", cfg.MaxConnIdleTime)
	}
}

func TestMemStore50xConcurrencyIdempotency(t *testing.T) {
	s := NewMemStore()
	ctx := context.Background()

	const n = 50
	var created, dedup atomic.Int32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, isDedup, err := s.SubmitAction(ctx, SubmitActionInput{
				IdempotencyKey:  "idem-50x-refund",
				ActionType:      "stripe.refund",
				TargetResource:  "ch_123",
				AmountCents:     2500,
				RequireApproval: true,
				RequesterID:     "operator-1",
			})
			if err != nil {
				t.Errorf("submit error: %v", err)
				return
			}
			if isDedup {
				dedup.Add(1)
			} else {
				created.Add(1)
			}
		}()
	}
	wg.Wait()

	if created.Load() != 1 || dedup.Load() != 49 {
		t.Fatalf("expected 1 created and 49 dedup, got created=%d dedup=%d", created.Load(), dedup.Load())
	}
}

func TestMemStoreFourEyesAndFencedLeaseAndRollback(t *testing.T) {
	s := NewMemStore()
	ctx := context.Background()

	act, dedup, err := s.SubmitAction(ctx, SubmitActionInput{
		IdempotencyKey:  "idem-approval-1",
		ActionType:      "stripe.refund",
		TargetResource:  "ch_999",
		AmountCents:     1500,
		RequireApproval: true,
		RequesterID:     "alice",
	})
	if err != nil || dedup {
		t.Fatalf("submit failed: err=%v dedup=%v", err, dedup)
	}
	if act.State != StatePendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got %s", act.State)
	}

	// Same actor approval must fail four-eyes check.
	if _, err := s.ApproveAction(ctx, act.ID, "alice", "self-approve", ""); !errors.Is(err, ErrFourEyesViolation) {
		t.Fatalf("expected ErrFourEyesViolation, got %v", err)
	}

	// Distinct actor approves.
	approved, err := s.ApproveAction(ctx, act.ID, "bob", "lgtm", "")
	if err != nil {
		t.Fatalf("approve error: %v", err)
	}
	if approved.State != StateApproved {
		t.Fatalf("expected APPROVED, got %s", approved.State)
	}

	// Claim concurrently by 10 workers: only 1 succeeds.
	var claimed atomic.Int32
	var claimedAction *Action
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			a, err := s.ClaimRunnable(ctx, fmt.Sprintf("worker-%d", idx), 30*time.Second)
			if err == nil {
				claimed.Add(1)
				mu.Lock()
				claimedAction = a
				mu.Unlock()
			} else if !errors.Is(err, ErrNoRunnableAction) {
				t.Errorf("unexpected claim error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if claimed.Load() != 1 || claimedAction == nil {
		t.Fatalf("expected exactly 1 worker claim, got %d", claimed.Load())
	}

	// Stale worker cannot complete.
	if _, err := s.CompleteAction(ctx, CompleteInput{
		ActionID:     claimedAction.ID,
		LeaseOwner:   "wrong-worker",
		AttemptCount: claimedAction.AttemptCount,
	}); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost for stale owner, got %v", err)
	}

	// Expire lease & reap -> NEEDS_RECONCILIATION.
	if err := s.ExpireLeaseForTest(ctx, claimedAction.ID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("expire lease error: %v", err)
	}
	reaped, err := s.ReapExpiredLeases(ctx, "reaper")
	if err != nil || reaped != 1 {
		t.Fatalf("expected 1 reaped lease, got %d err=%v", reaped, err)
	}

	// Old lease holder cannot complete after reap -> ErrLeaseLost.
	if _, err := s.CompleteAction(ctx, CompleteInput{
		ActionID:     claimedAction.ID,
		LeaseOwner:   *claimedAction.LeaseOwner,
		AttemptCount: claimedAction.AttemptCount,
	}); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost after reap, got %v", err)
	}

	// Rollback from NEEDS_RECONCILIATION with NULL rollback_delta produces safe abort delta.
	rb, err := s.RollbackAction(ctx, claimedAction.ID, "bob", "abort after crash", "")
	if err != nil {
		t.Fatalf("rollback error: %v", err)
	}
	if rb.State != StateRolledBack {
		t.Fatalf("expected ROLLED_BACK, got %s", rb.State)
	}
	var delta map[string]any
	if err := json.Unmarshal(rb.RollbackDelta, &delta); err != nil {
		t.Fatalf("unmarshal rollback delta: %v", err)
	}
	if delta["compensating_action"] != "abort_uncommitted" {
		t.Fatalf("expected abort_uncommitted, got %v", delta["compensating_action"])
	}

	// Second rollback returns ErrAlreadyRolledBack.
	if _, err := s.RollbackAction(ctx, claimedAction.ID, "bob", "second", ""); !errors.Is(err, ErrAlreadyRolledBack) {
		t.Fatalf("expected ErrAlreadyRolledBack, got %v", err)
	}
}

func TestMemStoreOtelRingBufferCap(t *testing.T) {
	s := NewMemStore()
	ctx := context.Background()

	batch := make([]otel.Span, 5100)
	for i := range batch {
		batch[i] = otel.Span{
			TraceID:     "0123456789abcdef0123456789abcdef",
			SpanID:      fmt.Sprintf("%016x", i+1),
			Name:        "ring.test",
			ServiceName: "actguard",
			StatusCode:  "OK",
			StartTimeNs: int64(1734400000000000000 + i),
			DurationNs:  1000,
		}
	}
	if err := s.InsertOtelSpans(ctx, batch); err != nil {
		t.Fatalf("insert spans error: %v", err)
	}
	if len(s.spans) != otelRingCap {
		t.Fatalf("expected %d spans in ring buffer, got %d", otelRingCap, len(s.spans))
	}
}
