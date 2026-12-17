# ADR 001: PostgreSQL 16 Lease Fencing and Crash Reconciliation

- Status: Accepted
- Date: 2026-12-17
- Scope: `migrations/001_init.up.sql`, `internal/store`

## Context

Autonomous agent side effects (such as payment refunds, inventory mutations, and external API writes) cannot safely rely on blind retry loops. If a worker process crashes after dispatching an external side effect but before committing completion in the database, a naive timeout retry causes double execution. Conversely, leaving an action stuck in `IN_FLIGHT` forever stalls downstream workflows.

## Decision

ActGuard enforces at-most-once execution semantics and explicit crash quarantine in PostgreSQL 16:

1. **Idempotent Submission (`UNIQUE (idempotency_key)`):**
   Every action carries a caller-supplied `idempotency_key`. Submissions insert with `ON CONFLICT (idempotency_key) DO NOTHING RETURNING *` and return the existing record with `deduplicated = true` on conflict.
2. **Lock-Free Worker Claim (`SELECT FOR UPDATE SKIP LOCKED`):**
   Runnable rows (`state IN ('QUEUED', 'APPROVED')`) are claimed via `FOR UPDATE SKIP LOCKED LIMIT 1`, atomically transitioning to `IN_FLIGHT`, setting `lease_owner`, extending `lease_expires_at = NOW() + INTERVAL '30 seconds'`, and incrementing `attempt_count`.
3. **Optimistic Lease Fencing on Completion:**
   Every transition from `IN_FLIGHT` to `COMPLETED`, `FAILED`, or `NEEDS_RECONCILIATION` MUST match `WHERE id = $1 AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3`. A `0`-row update returns `ErrLeaseLost` and suppresses all outbox and ledger side effects.
4. **Stale-Lease Quarantine (`IN_FLIGHT -> NEEDS_RECONCILIATION`):**
   Expired `IN_FLIGHT` leases (`lease_expires_at < NOW()`) are never blindly re-executed. A reaper moves them to `NEEDS_RECONCILIATION`, requiring an explicit `ReconcileAction` (`COMMIT_EXTERNAL` or `ABORT_SAFE`) or `RollbackAction` using stored inverse `rollback_delta` JSON.

## Consequences

- **Positive:** Eliminates concurrent worker races and mid-flight crash double-writes without distributed consensus overhead or external lock managers.
- **Negative:** Requires human or operator reconciliation whenever a worker crashes mid-flight with ambiguous downstream commit state.
- **Operational Bound:** `pgxpool` is bounded (`MaxConns=10`, `MinConns=0`, `MaxConnIdleTime=30s`) so serverless Postgres scales to zero when idle.
