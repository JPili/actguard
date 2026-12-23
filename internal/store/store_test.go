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

func TestMemStoreLazyLeaseReapingAcrossOperations(t *testing.T) {
	ctx := context.Background()

	// Helper creates an approved, claimed, and expired IN_FLIGHT action.
	seedExpired := func(t *testing.T, s *MemStore, key string) *Action {
		t.Helper()
		act, _, err := s.SubmitAction(ctx, SubmitActionInput{
			IdempotencyKey:  key,
			ActionType:      "orders.cancel",
			TargetResource:  "ord_" + key,
			RequireApproval: true,
			RequesterID:     "alice",
		})
		if err != nil {
			t.Fatalf("submit failed: %v", err)
		}
		if _, err := s.ApproveAction(ctx, act.ID, "bob", "ok", ""); err != nil {
			t.Fatalf("approve failed: %v", err)
		}
		claimed, err := s.ClaimActionByID(ctx, act.ID, "worker-lazy", 30*time.Second)
		if err != nil {
			t.Fatalf("claim failed: %v", err)
		}
		if err := s.ExpireLeaseForTest(ctx, claimed.ID, time.Now().UTC().Add(-time.Minute)); err != nil {
			t.Fatalf("expire failed: %v", err)
		}
		return claimed
	}

	// 1. ReconcileAction lazily reaps expired IN_FLIGHT prior to cur.State == StateNeedsReconciliation check.
	{
		s := NewMemStore()
		claimed := seedExpired(t, s, "lazy-reconcile")
		reconciled, err := s.ReconcileAction(ctx, claimed.ID, ReconcileAbortSafe, "", "operator-1", "")
		if err != nil {
			t.Fatalf("expected ReconcileAction to lazily reap and abort, got err=%v", err)
		}
		if reconciled.State != StateRolledBack {
			t.Fatalf("expected ROLLED_BACK after lazy reap + reconcile, got %s", reconciled.State)
		}
	}

	// 2. GetAction, GetSnapshot, SubmitAction, ClaimRunnable, ClaimActionByID, ApproveAction, RejectAction all reap lazily.
	cases := []struct {
		name string
		fn   func(t *testing.T, s *MemStore, expiredID string)
	}{
		{
			name: "GetAction",
			fn: func(t *testing.T, s *MemStore, expiredID string) {
				got, _, err := s.GetAction(ctx, expiredID)
				if err != nil || got.State != StateNeedsReconciliation {
					t.Fatalf("GetAction expected NEEDS_RECONCILIATION, got %+v err=%v", got, err)
				}
			},
		},
		{
			name: "GetSnapshot",
			fn: func(t *testing.T, s *MemStore, _ string) {
				snap, err := s.GetSnapshot(ctx, 20)
				if err != nil || snap.Metrics.NeedsReconciliation != 1 || snap.Metrics.InFlight != 0 {
					t.Fatalf("GetSnapshot expected NeedsReconciliation=1 InFlight=0, got %+v err=%v", snap.Metrics, err)
				}
			},
		},
		{
			name: "SubmitAction",
			fn: func(t *testing.T, s *MemStore, _ string) {
				_, _, err := s.SubmitAction(ctx, SubmitActionInput{
					IdempotencyKey: "trigger-submit",
					ActionType:     "orders.lookup",
					TargetResource: "ord_2",
					RequesterID:    "alice",
				})
				if err != nil {
					t.Fatalf("SubmitAction err=%v", err)
				}
			},
		},
		{
			name: "ClaimRunnable",
			fn: func(t *testing.T, s *MemStore, _ string) {
				_, err := s.ClaimRunnable(ctx, "worker-2", 30*time.Second)
				if !errors.Is(err, ErrNoRunnableAction) {
					t.Fatalf("expected ErrNoRunnableAction, got %v", err)
				}
			},
		},
		{
			name: "ClaimActionByID",
			fn: func(t *testing.T, s *MemStore, expiredID string) {
				_, err := s.ClaimActionByID(ctx, expiredID, "worker-2", 30*time.Second)
				if !errors.Is(err, ErrNoRunnableAction) {
					t.Fatalf("expected ErrNoRunnableAction, got %v", err)
				}
			},
		},
		{
			name: "ApproveAction",
			fn: func(t *testing.T, s *MemStore, _ string) {
				pending, _, _ := s.SubmitAction(ctx, SubmitActionInput{
					IdempotencyKey:  "pending-app",
					ActionType:      "stripe.refund",
					TargetResource:  "ch_app",
					RequireApproval: true,
					RequesterID:     "alice",
				})
				// Re-expire a fresh action right before ApproveAction
				c2 := seedExpired(t, s, "lazy-during-approve")
				if _, err := s.ApproveAction(ctx, pending.ID, "bob", "ok", ""); err != nil {
					t.Fatalf("ApproveAction err=%v", err)
				}
				s.SetIdleReaper(true)
				got, _, _ := s.GetAction(ctx, c2.ID)
				if got.State != StateNeedsReconciliation {
					t.Fatalf("expected c2 reaped during ApproveAction, got %s", got.State)
				}
			},
		},
		{
			name: "RejectAction",
			fn: func(t *testing.T, s *MemStore, _ string) {
				pending, _, _ := s.SubmitAction(ctx, SubmitActionInput{
					IdempotencyKey:  "pending-rej",
					ActionType:      "stripe.refund",
					TargetResource:  "ch_rej",
					RequireApproval: true,
					RequesterID:     "alice",
				})
				c2 := seedExpired(t, s, "lazy-during-reject")
				if _, err := s.RejectAction(ctx, pending.ID, "bob", "no", ""); err != nil {
					t.Fatalf("RejectAction err=%v", err)
				}
				s.SetIdleReaper(true)
				got, _, _ := s.GetAction(ctx, c2.ID)
				if got.State != StateNeedsReconciliation {
					t.Fatalf("expected c2 reaped during RejectAction, got %s", got.State)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemStore()
			claimed := seedExpired(t, s, "case-"+tc.name)
			tc.fn(t, s, claimed.ID)
			// Verify claimed was transitioned to NEEDS_RECONCILIATION.
			s.SetIdleReaper(true)
			got, _, err := s.GetAction(ctx, claimed.ID)
			if err != nil || got.State != StateNeedsReconciliation {
				t.Fatalf("%s: expected NEEDS_RECONCILIATION, got %+v err=%v", tc.name, got, err)
			}
		})
	}
}
