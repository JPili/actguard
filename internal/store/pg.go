package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/JPili/actguard/internal/otel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	NeonMaxConns        int32 = 10
	NeonMinConns        int32 = 0
	NeonMaxConnIdleTime       = 30 * time.Second
)

// PgStore implements Store backed by PostgreSQL 16 via pgxpool.
type PgStore struct {
	pool       *pgxpool.Pool
	idleReaper atomic.Bool
}

// SetIdleReaper toggles whether background ticker reaping is active.
// When false (default), expired leases are reaped lazily on store operations.
func (s *PgStore) SetIdleReaper(enabled bool) {
	s.idleReaper.Store(enabled)
}

// NewPoolConfig builds a Neon-friendly bounded pgxpool.Config.
func NewPoolConfig(databaseURL string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = NeonMaxConns
	cfg.MinConns = NeonMinConns
	cfg.MaxConnIdleTime = NeonMaxConnIdleTime
	return cfg, nil
}

// NewPgStore opens a bounded pgxpool connection pool.
func NewPgStore(ctx context.Context, databaseURL string) (*PgStore, error) {
	cfg, err := NewPoolConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pgxpool: %w", err)
	}
	return &PgStore{pool: pool}, nil
}

func (s *PgStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PgStore) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

// Pool exposes the underlying pgxpool for diagnostics/tests.
func (s *PgStore) Pool() *pgxpool.Pool {
	return s.pool
}

const actionColumns = `
	id::text, idempotency_key, tenant_id, action_type, target_resource,
	payload, rollback_delta, amount_cents, currency, state, risk_tier,
	requester_id, approver_id, lease_owner, lease_expires_at, attempt_count,
	external_ref_id, last_error, trace_id, created_at, updated_at, completed_at
`

func scanAction(row pgx.Row) (*Action, error) {
	var a Action
	var payload []byte
	var rollbackDelta []byte
	err := row.Scan(
		&a.ID, &a.IdempotencyKey, &a.TenantID, &a.ActionType, &a.TargetResource,
		&payload, &rollbackDelta, &a.AmountCents, &a.Currency, &a.State, &a.RiskTier,
		&a.RequesterID, &a.ApproverID, &a.LeaseOwner, &a.LeaseExpiresAt, &a.AttemptCount,
		&a.ExternalRefID, &a.LastError, &a.TraceID, &a.CreatedAt, &a.UpdatedAt, &a.CompletedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		a.Payload = json.RawMessage(`{}`)
	} else {
		a.Payload = json.RawMessage(payload)
	}
	if len(rollbackDelta) > 0 {
		a.RollbackDelta = json.RawMessage(rollbackDelta)
	}
	return &a, nil
}

func normalizeSubmitInput(in SubmitActionInput) SubmitActionInput {
	if in.TenantID == "" {
		in.TenantID = "sandbox"
	}
	if in.Currency == "" {
		in.Currency = "USD"
	}
	if len(in.PayloadJSON) == 0 {
		in.PayloadJSON = json.RawMessage(`{}`)
	}
	if in.RiskTier == "" {
		if in.RequireApproval {
			in.RiskTier = RiskWriteApprovalRequired
		} else {
			in.RiskTier = RiskReadAuto
		}
	}
	if in.RequesterID == "" {
		in.RequesterID = "system"
	}
	if in.LeaseTTL <= 0 {
		in.LeaseTTL = 30 * time.Second
	}
	return in
}

func initialStateForSubmit(in SubmitActionInput) (state string, leaseOwner *string, leaseExpiresAt *time.Time, attemptCount int32) {
	if in.RequireApproval || in.RiskTier == RiskWriteApprovalRequired {
		return StatePendingApproval, nil, nil, 0
	}
	if in.StartInFlight {
		owner := in.LeaseOwner
		if owner == "" {
			owner = "actguard-worker"
		}
		exp := time.Now().UTC().Add(in.LeaseTTL)
		return StateInFlight, &owner, &exp, 1
	}
	return StateQueued, nil, nil, 0
}

func (s *PgStore) SubmitAction(ctx context.Context, in SubmitActionInput) (*Action, bool, error) {
	in = normalizeSubmitInput(in)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !s.idleReaper.Load() {
		if _, err := s.reapExpiredLeasesTx(ctx, tx, "lazy-reaper"); err != nil {
			return nil, false, err
		}
	}

	a, dedup, err := s.submitActionTx(ctx, tx, in)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return a, dedup, nil
}

func (s *PgStore) submitActionTx(ctx context.Context, tx pgx.Tx, in SubmitActionInput) (*Action, bool, error) {
	state, leaseOwner, leaseExp, attempts := initialStateForSubmit(in)
	row := tx.QueryRow(ctx, `
		INSERT INTO actions (
			idempotency_key, tenant_id, action_type, target_resource, payload,
			amount_cents, currency, state, risk_tier, requester_id,
			lease_owner, lease_expires_at, attempt_count, trace_id
		)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (idempotency_key) DO NOTHING
		RETURNING `+actionColumns,
		in.IdempotencyKey, in.TenantID, in.ActionType, in.TargetResource, string(in.PayloadJSON),
		in.AmountCents, in.Currency, state, in.RiskTier, in.RequesterID,
		leaseOwner, leaseExp, attempts, in.TraceID,
	)
	a, err := scanAction(row)
	if err == nil {
		if err := insertTransitionTx(ctx, tx, a.ID, "", a.State, in.RequesterID, "submitted", in.TraceID); err != nil {
			return nil, false, err
		}
		return a, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, mapPgError(err)
	}

	existing, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+` FROM actions WHERE idempotency_key = $1
	`, in.IdempotencyKey))
	if err != nil {
		return nil, false, mapPgError(err)
	}
	return existing, true, nil
}

func (s *PgStore) GetAction(ctx context.Context, actionID string) (*Action, []ActionTransition, error) {
	if !s.idleReaper.Load() {
		if _, err := s.ReapExpiredLeases(ctx, "lazy-reaper"); err != nil {
			return nil, nil, err
		}
	}
	a, err := scanAction(s.pool.QueryRow(ctx, `
		SELECT `+actionColumns+` FROM actions WHERE id = $1::uuid
	`, actionID))
	if err != nil {
		return nil, nil, mapPgError(err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id::text, action_id::text, COALESCE(from_state, ''), to_state, actor_id, reason, trace_id, created_at
		FROM action_transitions
		WHERE action_id = $1::uuid
		ORDER BY id ASC
	`, actionID)
	if err != nil {
		return nil, nil, mapPgError(err)
	}
	defer rows.Close()

	var transitions []ActionTransition
	for rows.Next() {
		var t ActionTransition
		if err := rows.Scan(&t.ID, &t.ActionID, &t.FromState, &t.ToState, &t.ActorID, &t.Reason, &t.TraceID, &t.CreatedAt); err != nil {
			return nil, nil, err
		}
		transitions = append(transitions, t)
	}
	return a, transitions, rows.Err()
}

func (s *PgStore) ApproveAction(ctx context.Context, actionID, approverID, comment, traceID string) (*Action, error) {
	return s.reviewAction(ctx, actionID, approverID, StateApproved, comment, traceID)
}

func (s *PgStore) RejectAction(ctx context.Context, actionID, approverID, reason, traceID string) (*Action, error) {
	return s.reviewAction(ctx, actionID, approverID, StateRejected, reason, traceID)
}

func (s *PgStore) reviewAction(ctx context.Context, actionID, approverID, targetState, reason, traceID string) (*Action, error) {
	if strings.TrimSpace(approverID) == "" {
		return nil, ErrFourEyesViolation
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !s.idleReaper.Load() {
		if _, err := s.reapExpiredLeasesTx(ctx, tx, "lazy-reaper"); err != nil {
			return nil, err
		}
	}

	cur, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+` FROM actions WHERE id = $1::uuid FOR UPDATE
	`, actionID))
	if err != nil {
		return nil, mapPgError(err)
	}
	if cur.State != StatePendingApproval {
		return nil, ErrInvalidStateTransition
	}
	if cur.RequesterID == approverID {
		return nil, ErrFourEyesViolation
	}

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = $2, approver_id = $3, updated_at = NOW()
		WHERE id = $1::uuid AND state = 'PENDING_APPROVAL'
		RETURNING `+actionColumns,
		actionID, targetState, approverID,
	))
	if err != nil {
		return nil, mapPgError(err)
	}

	if err := insertTransitionTx(ctx, tx, updated.ID, cur.State, updated.State, approverID, reason, traceID); err != nil {
		return nil, err
	}
	if targetState == StateRejected {
		if err := insertOutboxTx(ctx, tx, updated.ID, "actguard.actions", "action.rejected", updated.Payload); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, mapPgError(err)
	}
	return updated, nil
}

func (s *PgStore) ClaimRunnable(ctx context.Context, workerID string, leaseTTL time.Duration) (*Action, error) {
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !s.idleReaper.Load() {
		if _, err := s.reapExpiredLeasesTx(ctx, tx, "lazy-reaper"); err != nil {
			return nil, err
		}
	}

	cur, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+`
		FROM actions
		WHERE state IN ('QUEUED', 'APPROVED')
		ORDER BY created_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	`))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNoRunnableAction
		}
		return nil, mapPgError(err)
	}

	exp := time.Now().UTC().Add(leaseTTL)
	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'IN_FLIGHT',
		    lease_owner = $2,
		    lease_expires_at = $3,
		    attempt_count = attempt_count + 1,
		    updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING `+actionColumns,
		cur.ID, workerID, exp,
	))
	if err != nil {
		return nil, mapPgError(err)
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, cur.State, StateInFlight, workerID, "lease_claimed", updated.TraceID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) ClaimActionByID(ctx context.Context, actionID, workerID string, leaseTTL time.Duration) (*Action, error) {
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !s.idleReaper.Load() {
		if _, err := s.reapExpiredLeasesTx(ctx, tx, "lazy-reaper"); err != nil {
			return nil, err
		}
	}

	cur, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+`
		FROM actions
		WHERE id = $1::uuid AND state IN ('QUEUED', 'APPROVED')
		FOR UPDATE SKIP LOCKED
	`, actionID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNoRunnableAction
		}
		return nil, mapPgError(err)
	}

	exp := time.Now().UTC().Add(leaseTTL)
	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'IN_FLIGHT',
		    lease_owner = $2,
		    lease_expires_at = $3,
		    attempt_count = attempt_count + 1,
		    updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING `+actionColumns,
		cur.ID, workerID, exp,
	))
	if err != nil {
		return nil, mapPgError(err)
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, cur.State, StateInFlight, workerID, "lease_claimed", updated.TraceID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) ReapExpiredLeases(ctx context.Context, actorID string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	n, err := s.reapExpiredLeasesTx(ctx, tx, actorID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PgStore) reapExpiredLeasesTx(ctx context.Context, tx pgx.Tx, actorID string) (int, error) {
	if actorID == "" {
		actorID = "lease-reaper"
	}
	rows, err := tx.Query(ctx, `
		UPDATE actions
		SET state = 'NEEDS_RECONCILIATION',
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    last_error = COALESCE(last_error, 'lease expired during execution'),
		    updated_at = NOW()
		WHERE state = 'IN_FLIGHT' AND lease_expires_at < NOW()
		RETURNING id::text, trace_id
	`)
	if err != nil {
		return 0, mapPgError(err)
	}

	type reapedRow struct {
		id      string
		traceID string
	}
	var reaped []reapedRow
	for rows.Next() {
		var r reapedRow
		if err := rows.Scan(&r.id, &r.traceID); err != nil {
			rows.Close()
			return 0, err
		}
		reaped = append(reaped, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, r := range reaped {
		if err := insertTransitionTx(ctx, tx, r.id, StateInFlight, StateNeedsReconciliation, actorID, "lease_expired_reaped", r.traceID); err != nil {
			return 0, err
		}
	}
	return len(reaped), nil
}

func (s *PgStore) ExpireLeaseForTest(ctx context.Context, actionID string, expiredAt time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE actions
		SET lease_expires_at = $2, updated_at = NOW()
		WHERE id = $1::uuid AND state = 'IN_FLIGHT'
	`, actionID, expiredAt)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidStateTransition
	}
	return nil
}

func (s *PgStore) CompleteAction(ctx context.Context, in CompleteInput) (*Action, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var deltaStr *string
	if len(in.RollbackDeltaJSON) > 0 {
		s := string(in.RollbackDeltaJSON)
		deltaStr = &s
	}
	var extRef *string
	if in.ExternalRefID != "" {
		extRef = &in.ExternalRefID
	}

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'COMPLETED',
		    external_ref_id = $4,
		    rollback_delta = $5::jsonb,
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1::uuid AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3
		RETURNING `+actionColumns,
		in.ActionID, in.LeaseOwner, in.AttemptCount, extRef, deltaStr,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrLeaseLost
		}
		return nil, mapPgError(err)
	}

	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = updated.TraceID
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, StateInFlight, StateCompleted, actor, "completed", traceID); err != nil {
		return nil, err
	}
	if err := insertOutboxTx(ctx, tx, updated.ID, "actguard.actions", "action.completed", updated.Payload); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) FailAction(ctx context.Context, in FailInput) (*Action, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'FAILED',
		    last_error = $4,
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    updated_at = NOW()
		WHERE id = $1::uuid AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3
		RETURNING `+actionColumns,
		in.ActionID, in.LeaseOwner, in.AttemptCount, in.LastError,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrLeaseLost
		}
		return nil, mapPgError(err)
	}

	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = updated.TraceID
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, StateInFlight, StateFailed, actor, in.LastError, traceID); err != nil {
		return nil, err
	}
	if err := insertOutboxTx(ctx, tx, updated.ID, "actguard.actions", "action.failed", updated.Payload); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) MarkNeedsReconciliation(ctx context.Context, in NeedsReconciliationInput) (*Action, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'NEEDS_RECONCILIATION',
		    last_error = $4,
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    updated_at = NOW()
		WHERE id = $1::uuid AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3
		RETURNING `+actionColumns,
		in.ActionID, in.LeaseOwner, in.AttemptCount, in.LastError,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrLeaseLost
		}
		return nil, mapPgError(err)
	}

	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = updated.TraceID
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, StateInFlight, StateNeedsReconciliation, actor, in.LastError, traceID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) ReconcileAction(ctx context.Context, actionID, resolution, externalRefID, actorID, traceID string) (*Action, error) {
	if actorID == "" {
		actorID = "operator"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !s.idleReaper.Load() {
		if _, err := s.reapExpiredLeasesTx(ctx, tx, "lazy-reaper"); err != nil {
			return nil, err
		}
	}

	cur, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+` FROM actions WHERE id = $1::uuid FOR UPDATE
	`, actionID))
	if err != nil {
		return nil, mapPgError(err)
	}
	if cur.State != StateNeedsReconciliation {
		return nil, ErrInvalidStateTransition
	}

	var targetState, eventType, topic string
	var deltaBytes []byte
	switch resolution {
	case ReconcileCommitExternal:
		targetState = StateCompleted
		topic = "actguard.actions"
		eventType = "action.reconciled_commit"
		if len(cur.RollbackDelta) == 0 {
			deltaBytes, _ = json.Marshal(map[string]any{
				"compensating_action": "reverse_" + cur.ActionType,
				"target_resource":     cur.TargetResource,
				"before":              map[string]any{"state": "NEEDS_RECONCILIATION"},
				"after":               map[string]any{"state": "COMPLETED", "external_ref_id": externalRefID},
			})
		} else {
			deltaBytes = cur.RollbackDelta
		}
	case ReconcileAbortSafe:
		targetState = StateRolledBack
		topic = "actguard.rollbacks"
		eventType = "action.reconciled_abort"
		deltaBytes, _ = json.Marshal(map[string]any{
			"compensating_action": "abort_uncommitted",
			"target_resource":     cur.TargetResource,
			"before":              nil,
			"after":               map[string]any{"aborted": true},
		})
	default:
		return nil, ErrInvalidStateTransition
	}

	var extRef *string
	if externalRefID != "" {
		extRef = &externalRefID
	} else {
		extRef = cur.ExternalRefID
	}

	var completedAt *time.Time
	if targetState == StateCompleted {
		now := time.Now().UTC()
		completedAt = &now
	}

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = $2,
		    external_ref_id = $3,
		    rollback_delta = $4::jsonb,
		    completed_at = COALESCE(completed_at, $5),
		    updated_at = NOW()
		WHERE id = $1::uuid AND state = 'NEEDS_RECONCILIATION'
		RETURNING `+actionColumns,
		actionID, targetState, extRef, string(deltaBytes), completedAt,
	))
	if err != nil {
		return nil, mapPgError(err)
	}

	if traceID == "" {
		traceID = updated.TraceID
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, cur.State, targetState, actorID, "reconcile:"+resolution, traceID); err != nil {
		return nil, err
	}
	if err := insertOutboxTx(ctx, tx, updated.ID, topic, eventType, deltaBytes); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) RollbackAction(ctx context.Context, actionID, actorID, reason, traceID string) (*Action, error) {
	if actorID == "" {
		actorID = "operator"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	cur, err := scanAction(tx.QueryRow(ctx, `
		SELECT `+actionColumns+` FROM actions WHERE id = $1::uuid FOR UPDATE
	`, actionID))
	if err != nil {
		return nil, mapPgError(err)
	}
	if cur.State == StateRolledBack {
		return nil, ErrAlreadyRolledBack
	}
	if cur.State != StateCompleted && cur.State != StateNeedsReconciliation {
		return nil, ErrInvalidStateTransition
	}

	var deltaBytes []byte
	if cur.State == StateNeedsReconciliation && len(cur.RollbackDelta) == 0 {
		deltaBytes, _ = json.Marshal(map[string]any{
			"compensating_action": "abort_uncommitted",
			"before":              nil,
			"after":               map[string]any{"aborted": true},
		})
	} else if len(cur.RollbackDelta) > 0 {
		deltaBytes = cur.RollbackDelta
	} else {
		deltaBytes, _ = json.Marshal(map[string]any{
			"compensating_action": "compensate_" + cur.ActionType,
			"target_resource":     cur.TargetResource,
			"before":              map[string]any{"state": cur.State},
			"after":               map[string]any{"state": StateRolledBack, "reason": reason},
		})
	}

	updated, err := scanAction(tx.QueryRow(ctx, `
		UPDATE actions
		SET state = 'ROLLED_BACK',
		    rollback_delta = $2::jsonb,
		    updated_at = NOW()
		WHERE id = $1::uuid AND state IN ('COMPLETED', 'NEEDS_RECONCILIATION')
		RETURNING `+actionColumns,
		actionID, string(deltaBytes),
	))
	if err != nil {
		return nil, mapPgError(err)
	}

	if traceID == "" {
		traceID = updated.TraceID
	}
	if err := insertTransitionTx(ctx, tx, updated.ID, cur.State, StateRolledBack, actorID, reason, traceID); err != nil {
		return nil, err
	}
	if err := insertOutboxTx(ctx, tx, updated.ID, "actguard.rollbacks", "action.rolled_back", deltaBytes); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *PgStore) RecordWebhookEvent(ctx context.Context, in WebhookEventInput) (*WebhookEventResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var insertedID string
	err = tx.QueryRow(ctx, `
		INSERT INTO webhook_events (
			provider, event_id, event_type, signature_timestamp, payload_sha256, payload, disposition
		)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'ACCEPTED')
		ON CONFLICT (provider, event_id) DO NOTHING
		RETURNING id::text
	`, in.Provider, in.EventID, in.EventType, in.SignatureTimestamp, in.PayloadSHA256, string(in.PayloadJSON)).Scan(&insertedID)

	if errors.Is(err, pgx.ErrNoRows) {
		var existingSHA string
		var actionID *string
		err2 := tx.QueryRow(ctx, `
			SELECT payload_sha256, action_id::text
			FROM webhook_events
			WHERE provider = $1 AND event_id = $2
		`, in.Provider, in.EventID).Scan(&existingSHA, &actionID)
		if err2 != nil {
			return nil, mapPgError(err2)
		}
		if existingSHA != in.PayloadSHA256 {
			return nil, ErrPayloadMismatch
		}
		var existingAction *Action
		if actionID != nil {
			existingAction, _ = scanAction(tx.QueryRow(ctx, `SELECT `+actionColumns+` FROM actions WHERE id = $1::uuid`, *actionID))
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &WebhookEventResult{
			Disposition:  WebhookDuplicate,
			Action:       existingAction,
			Deduplicated: true,
		}, nil
	} else if err != nil {
		return nil, mapPgError(err)
	}

	var createdAction *Action
	if in.ActionInput != nil {
		ai := normalizeSubmitInput(*in.ActionInput)
		a, _, err := s.submitActionTx(ctx, tx, ai)
		if err != nil {
			return nil, err
		}
		createdAction = a
		if _, err := tx.Exec(ctx, `UPDATE webhook_events SET action_id = $2::uuid WHERE id = $1::uuid`, insertedID, a.ID); err != nil {
			return nil, mapPgError(err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &WebhookEventResult{
		Disposition:  WebhookAccepted,
		Action:       createdAction,
		Deduplicated: false,
	}, nil
}

func (s *PgStore) LookupMcpPolicy(ctx context.Context, toolName string) (*McpPolicy, error) {
	var p McpPolicy
	err := s.pool.QueryRow(ctx, `
		SELECT tool_name, risk_tier, allowed_arg_keys, max_amount_cents, updated_at
		FROM mcp_policies
		WHERE tool_name = $1
	`, toolName).Scan(&p.ToolName, &p.RiskTier, &p.AllowedArgKeys, &p.MaxAmountCents, &p.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return &p, nil
}

func (s *PgStore) InsertOtelSpans(ctx context.Context, spans []otel.Span) error {
	if len(spans) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	batch := &pgx.Batch{}
	for _, sp := range spans {
		attrsJSON, _ := json.Marshal(sp.Attributes)
		if len(attrsJSON) == 0 {
			attrsJSON = []byte(`{}`)
		}
		batch.Queue(`
			INSERT INTO otel_spans (
				trace_id, span_id, parent_span_id, name, service_name, status_code, attributes, start_time_ns, duration_ns
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
			ON CONFLICT (trace_id, span_id) DO NOTHING
		`, sp.TraceID, sp.SpanID, sp.ParentSpanID, sp.Name, sp.ServiceName, sp.StatusCode, string(attrsJSON), sp.StartTimeNs, sp.DurationNs)
	}
	br := tx.SendBatch(ctx, batch)
	for range spans {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return mapPgError(err)
		}
	}
	if err := br.Close(); err != nil {
		return mapPgError(err)
	}
	return tx.Commit(ctx)
}

func (s *PgStore) GetSnapshot(ctx context.Context, limit int) (*Snapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if !s.idleReaper.Load() {
		if _, err := s.ReapExpiredLeases(ctx, "lazy-reaper"); err != nil {
			return nil, err
		}
	}
	snap := &Snapshot{
		Actions:      make([]Action, 0),
		OutboxEvents: make([]OutboxEvent, 0),
		OtelSpans:    make([]OtelSpanRecord, 0),
		ChaosRuns:    make([]ChaosRun, 0),
		GeneratedAt:  time.Now().UTC(),
	}

	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE state = 'IN_FLIGHT')::int,
			COUNT(*) FILTER (WHERE state = 'NEEDS_RECONCILIATION')::int,
			COUNT(*) FILTER (WHERE state = 'COMPLETED')::int,
			COUNT(*) FILTER (WHERE state = 'REJECTED')::int
		FROM actions
	`).Scan(
		&snap.Metrics.TotalActions,
		&snap.Metrics.InFlight,
		&snap.Metrics.NeedsReconciliation,
		&snap.Metrics.Completed,
		&snap.Metrics.Rejected,
	)
	if err != nil {
		return nil, mapPgError(err)
	}

	actionRows, err := s.pool.Query(ctx, `SELECT `+actionColumns+` FROM actions ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, mapPgError(err)
	}
	for actionRows.Next() {
		a, err := scanAction(actionRows)
		if err != nil {
			actionRows.Close()
			return nil, err
		}
		snap.Actions = append(snap.Actions, *a)
	}
	actionRows.Close()

	outboxRows, err := s.pool.Query(ctx, `
		SELECT id::text, aggregate_id::text, topic, event_type, payload, status, attempts, next_attempt_at, published_at, created_at
		FROM outbox_events
		ORDER BY id DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, mapPgError(err)
	}
	for outboxRows.Next() {
		var o OutboxEvent
		var p []byte
		if err := outboxRows.Scan(&o.ID, &o.AggregateID, &o.Topic, &o.EventType, &p, &o.Status, &o.Attempts, &o.NextAttemptAt, &o.PublishedAt, &o.CreatedAt); err != nil {
			outboxRows.Close()
			return nil, err
		}
		o.Payload = json.RawMessage(p)
		snap.OutboxEvents = append(snap.OutboxEvents, o)
	}
	outboxRows.Close()

	spanRows, err := s.pool.Query(ctx, `
		SELECT seq_id::text, trace_id, span_id, parent_span_id, name, service_name, status_code, attributes, start_time_ns::text, duration_ns::text, created_at
		FROM otel_spans
		ORDER BY seq_id DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, mapPgError(err)
	}
	for spanRows.Next() {
		var sp OtelSpanRecord
		var attrsBytes []byte
		if err := spanRows.Scan(&sp.SeqID, &sp.TraceID, &sp.SpanID, &sp.ParentSpanID, &sp.Name, &sp.ServiceName, &sp.StatusCode, &attrsBytes, &sp.StartTimeNs, &sp.DurationNs, &sp.CreatedAt); err != nil {
			spanRows.Close()
			return nil, err
		}
		sp.Attributes = map[string]any{}
		if len(attrsBytes) > 0 {
			_ = json.Unmarshal(attrsBytes, &sp.Attributes)
		}
		snap.OtelSpans = append(snap.OtelSpans, sp)
	}
	spanRows.Close()

	chaosRows, err := s.pool.Query(ctx, `
		SELECT id::text, preset, trace_id, passed, verdict, duration_ms, created_at
		FROM chaos_runs
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, mapPgError(err)
	}
	for chaosRows.Next() {
		var cr ChaosRun
		var v []byte
		if err := chaosRows.Scan(&cr.ID, &cr.Preset, &cr.TraceID, &cr.Passed, &v, &cr.DurationMs, &cr.CreatedAt); err != nil {
			chaosRows.Close()
			return nil, err
		}
		cr.Verdict = json.RawMessage(v)
		snap.ChaosRuns = append(snap.ChaosRuns, cr)
	}
	chaosRows.Close()

	return snap, nil
}

func (s *PgStore) QueryTraces(ctx context.Context, traceID string) ([]OtelSpanRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT seq_id::text, trace_id, span_id, parent_span_id, name, service_name, status_code, attributes, start_time_ns::text, duration_ns::text, created_at
		FROM otel_spans
		WHERE trace_id = $1
		ORDER BY start_time_ns ASC, seq_id ASC
	`, traceID)
	if err != nil {
		return nil, mapPgError(err)
	}
	defer rows.Close()

	out := make([]OtelSpanRecord, 0)
	for rows.Next() {
		var sp OtelSpanRecord
		var attrsBytes []byte
		if err := rows.Scan(&sp.SeqID, &sp.TraceID, &sp.SpanID, &sp.ParentSpanID, &sp.Name, &sp.ServiceName, &sp.StatusCode, &attrsBytes, &sp.StartTimeNs, &sp.DurationNs, &sp.CreatedAt); err != nil {
			return nil, err
		}
		sp.Attributes = map[string]any{}
		if len(attrsBytes) > 0 {
			_ = json.Unmarshal(attrsBytes, &sp.Attributes)
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

func (s *PgStore) InsertChaosRun(ctx context.Context, run ChaosRun) (*ChaosRun, error) {
	if len(run.Verdict) == 0 {
		run.Verdict = json.RawMessage(`{}`)
	}
	var out ChaosRun
	var v []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO chaos_runs (preset, trace_id, passed, verdict, duration_ms)
		VALUES ($1, $2, $3, $4::jsonb, $5)
		RETURNING id::text, preset, trace_id, passed, verdict, duration_ms, created_at
	`, run.Preset, run.TraceID, run.Passed, string(run.Verdict), run.DurationMs).Scan(
		&out.ID, &out.Preset, &out.TraceID, &out.Passed, &v, &out.DurationMs, &out.CreatedAt,
	)
	if err != nil {
		return nil, mapPgError(err)
	}
	out.Verdict = json.RawMessage(v)
	return &out, nil
}

func (s *PgStore) PublishPendingOutbox(ctx context.Context, limit int) ([]OutboxEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		WITH picked AS (
			SELECT id
			FROM outbox_events
			WHERE status = 'PENDING' AND next_attempt_at <= NOW()
			ORDER BY next_attempt_at ASC, id ASC
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		UPDATE outbox_events o
		SET status = 'PUBLISHED',
		    attempts = attempts + 1,
		    published_at = NOW()
		FROM picked
		WHERE o.id = picked.id
		RETURNING o.id::text, o.aggregate_id::text, o.topic, o.event_type, o.payload, o.status, o.attempts, o.next_attempt_at, o.published_at, o.created_at
	`, limit)
	if err != nil {
		return nil, mapPgError(err)
	}

	var published []OutboxEvent
	for rows.Next() {
		var o OutboxEvent
		var p []byte
		if err := rows.Scan(&o.ID, &o.AggregateID, &o.Topic, &o.EventType, &p, &o.Status, &o.Attempts, &o.NextAttemptAt, &o.PublishedAt, &o.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		o.Payload = json.RawMessage(p)
		published = append(published, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return published, nil
}

func insertTransitionTx(ctx context.Context, tx pgx.Tx, actionID, fromState, toState, actorID, reason, traceID string) error {
	var fromPtr *string
	if fromState != "" {
		fromPtr = &fromState
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO action_transitions (action_id, from_state, to_state, actor_id, reason, trace_id)
		VALUES ($1::uuid, $2, $3, $4, $5, $6)
	`, actionID, fromPtr, toState, actorID, reason, traceID)
	return mapPgError(err)
}

func insertOutboxTx(ctx context.Context, tx pgx.Tx, aggregateID, topic, eventType string, payload []byte) error {
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (aggregate_id, topic, event_type, payload)
		VALUES ($1::uuid, $2, $3, $4::jsonb)
	`, aggregateID, topic, eventType, string(payload))
	return mapPgError(err)
}

func mapPgError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.ConstraintName == "chk_four_eyes_rbac" {
			return ErrFourEyesViolation
		}
		if pgErr.Code == "22P02" { // invalid_text_representation (e.g. bad UUID)
			return ErrNotFound
		}
	}
	return err
}
