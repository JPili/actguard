package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
)

func openTestPgStore(t *testing.T) *store.PgStore {
	t.Helper()
	dbURL := os.Getenv("ACTGUARD_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("ACTGUARD_TEST_DATABASE_URL not set; skipping PostgreSQL 16 integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pg, err := store.NewPgStore(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPgStore failed: %v", err)
	}
	t.Cleanup(pg.Close)

	if err := pg.Ping(ctx); err != nil {
		t.Fatalf("postgres ping failed: %v", err)
	}

	upSQL, err := os.ReadFile(filepath.Join("..", "..", "migrations", "001_init.up.sql"))
	if err != nil {
		t.Fatalf("read 001_init.up.sql: %v", err)
	}
	downSQL, err := os.ReadFile(filepath.Join("..", "..", "migrations", "001_init.down.sql"))
	if err != nil {
		t.Fatalf("read 001_init.down.sql: %v", err)
	}

	if _, err := pg.Pool().Exec(ctx, string(downSQL)); err != nil {
		t.Fatalf("exec 001_init.down.sql: %v", err)
	}
	if _, err := pg.Pool().Exec(ctx, string(upSQL)); err != nil {
		t.Fatalf("exec 001_init.up.sql: %v", err)
	}
	return pg
}

func TestPostgres16FullFailureModesAndMigrations(t *testing.T) {
	pg := openTestPgStore(t)
	ctx := context.Background()

	// 1. 50x concurrency race test on SubmitAction
	const n = 50
	var created, dedup atomic.Int32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, isDedup, err := pg.SubmitAction(ctx, store.SubmitActionInput{
				IdempotencyKey:  "pg-50x-refund",
				TenantID:        "sandbox",
				ActionType:      "stripe.refund",
				TargetResource:  "ch_pg_50x",
				PayloadJSON:     json.RawMessage(`{"amount_cents":2500}`),
				AmountCents:     2500,
				Currency:        "USD",
				RequireApproval: true,
				RiskTier:        store.RiskWriteApprovalRequired,
				RequesterID:     "pg-operator",
				TraceID:         "0123456789abcdef0123456789abcdef",
			})
			if err != nil {
				t.Errorf("SubmitAction error: %v", err)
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

	// 2. Four-eyes RBAC (both Go and SQL chk_four_eyes_rbac)
	act, _, err := pg.SubmitAction(ctx, store.SubmitActionInput{
		IdempotencyKey:  "pg-four-eyes",
		ActionType:      "stripe.refund",
		TargetResource:  "ch_pg_fe",
		AmountCents:     1000,
		RequireApproval: true,
		RequesterID:     "alice",
	})
	if err != nil {
		t.Fatalf("submit error: %v", err)
	}
	if _, err := pg.ApproveAction(ctx, act.ID, "alice", "self", ""); !errors.Is(err, store.ErrFourEyesViolation) {
		t.Fatalf("expected ErrFourEyesViolation, got %v", err)
	}
	// Direct SQL constraint check
	if _, err := pg.Pool().Exec(ctx, `UPDATE actions SET approver_id = requester_id, state = 'APPROVED' WHERE id = $1::uuid`, act.ID); err == nil {
		t.Fatal("expected SQL chk_four_eyes_rbac violation")
	}

	if _, err := pg.ApproveAction(ctx, act.ID, "bob", "approved", ""); err != nil {
		t.Fatalf("distinct approve error: %v", err)
	}

	// 3. Stale lease takeover / reaper -> NEEDS_RECONCILIATION -> fenced ErrLeaseLost -> Rollback
	claimed, err := pg.ClaimActionByID(ctx, act.ID, "worker-1", 30*time.Second)
	if err != nil {
		t.Fatalf("claim error: %v", err)
	}
	if err := pg.ExpireLeaseForTest(ctx, claimed.ID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("expire lease error: %v", err)
	}
	reaped, err := pg.ReapExpiredLeases(ctx, "pg-reaper")
	if err != nil || reaped != 1 {
		t.Fatalf("expected 1 reaped lease, got %d err=%v", reaped, err)
	}
	if _, err := pg.CompleteAction(ctx, store.CompleteInput{
		ActionID:     claimed.ID,
		LeaseOwner:   "worker-1",
		AttemptCount: claimed.AttemptCount,
	}); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost for stale worker, got %v", err)
	}

	rb, err := pg.RollbackAction(ctx, claimed.ID, "bob", "crash_abort", "")
	if err != nil || rb.State != store.StateRolledBack {
		t.Fatalf("expected ROLLED_BACK, got %v err=%v", rb, err)
	}
	if _, err := pg.RollbackAction(ctx, claimed.ID, "bob", "second", ""); !errors.Is(err, store.ErrAlreadyRolledBack) {
		t.Fatalf("expected ErrAlreadyRolledBack, got %v", err)
	}

	// 4. otel_spans 5,000-row ring buffer trigger verification
	spans := make([]otel.Span, 5200)
	traceID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for i := range spans {
		spans[i] = otel.Span{
			TraceID:     traceID,
			SpanID:      fmt.Sprintf("%016x", i+1),
			Name:        "pg.ring.test",
			ServiceName: "actguard",
			StatusCode:  "OK",
			StartTimeNs: int64(1734400000000000000 + i),
			DurationNs:  500,
		}
	}
	if err := pg.InsertOtelSpans(ctx, spans); err != nil {
		t.Fatalf("InsertOtelSpans error: %v", err)
	}
	var count int
	if err := pg.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM otel_spans`).Scan(&count); err != nil {
		t.Fatalf("count otel_spans: %v", err)
	}
	if count > 5000 {
		t.Fatalf("expected otel_spans ring buffer <= 5000 rows, got %d", count)
	}

	// 5. Clean down migration and re-up migration
	downSQL, _ := os.ReadFile(filepath.Join("..", "..", "migrations", "001_init.down.sql"))
	upSQL, _ := os.ReadFile(filepath.Join("..", "..", "migrations", "001_init.up.sql"))
	if _, err := pg.Pool().Exec(ctx, string(downSQL)); err != nil {
		t.Fatalf("down migration failed: %v", err)
	}
	if _, err := pg.Pool().Exec(ctx, string(upSQL)); err != nil {
		t.Fatalf("re-up migration failed: %v", err)
	}
}
