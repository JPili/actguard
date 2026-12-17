-- ActGuard PostgreSQL 16 Schema (001_init.up.sql)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    idempotency_key TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL DEFAULT 'sandbox',
    action_type TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    payload JSONB NOT NULL,
    rollback_delta JSONB,
    amount_cents BIGINT NOT NULL DEFAULT 0 CHECK (amount_cents >= 0),
    currency TEXT NOT NULL DEFAULT 'USD',
    state TEXT NOT NULL CHECK (
        state IN (
            'QUEUED',
            'PENDING_APPROVAL',
            'APPROVED',
            'REJECTED',
            'IN_FLIGHT',
            'COMPLETED',
            'FAILED',
            'NEEDS_RECONCILIATION',
            'ROLLED_BACK'
        )
    ),
    risk_tier TEXT NOT NULL CHECK (
        risk_tier IN (
            'READ_AUTO',
            'WRITE_APPROVAL_REQUIRED',
            'BLOCKED'
        )
    ),
    requester_id TEXT NOT NULL,
    approver_id TEXT,
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    external_ref_id TEXT,
    last_error TEXT,
    trace_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT chk_four_eyes_rbac CHECK (approver_id IS NULL OR approver_id <> requester_id),
    CONSTRAINT chk_approved_has_approver CHECK (state NOT IN ('APPROVED', 'REJECTED') OR approver_id IS NOT NULL)
);

CREATE INDEX idx_actions_state_lease
    ON actions (state, lease_expires_at)
    WHERE state IN ('QUEUED', 'APPROVED', 'IN_FLIGHT', 'NEEDS_RECONCILIATION');

CREATE INDEX idx_actions_created_desc
    ON actions (created_at DESC);

CREATE TABLE action_transitions (
    id BIGSERIAL PRIMARY KEY,
    action_id UUID NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
    from_state TEXT,
    to_state TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_action_transitions_action_id
    ON action_transitions (action_id, id DESC);

CREATE TABLE webhook_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    signature_timestamp TIMESTAMPTZ NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload JSONB NOT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('ACCEPTED', 'DUPLICATE', 'REJECTED')),
    action_id UUID REFERENCES actions(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, event_id)
);

CREATE TABLE mcp_policies (
    tool_name TEXT PRIMARY KEY,
    risk_tier TEXT NOT NULL CHECK (
        risk_tier IN (
            'READ_AUTO',
            'WRITE_APPROVAL_REQUIRED',
            'BLOCKED'
        )
    ),
    allowed_arg_keys TEXT[] NOT NULL DEFAULT '{}',
    max_amount_cents BIGINT NOT NULL DEFAULT 0 CHECK (max_amount_cents >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO mcp_policies (tool_name, risk_tier, allowed_arg_keys, max_amount_cents)
VALUES
    ('orders.lookup', 'READ_AUTO', ARRAY['order_id', 'tenant_id'], 0),
    ('ledger.balance', 'READ_AUTO', ARRAY['account_id', 'currency'], 0),
    ('stripe.refund', 'WRITE_APPROVAL_REQUIRED', ARRAY['charge_id', 'payment_intent', 'amount_cents', 'currency', 'reason'], 500000),
    ('orders.cancel', 'WRITE_APPROVAL_REQUIRED', ARRAY['order_id', 'reason'], 0),
    ('shell.exec', 'BLOCKED', ARRAY[]::TEXT[], 0),
    ('db.drop', 'BLOCKED', ARRAY[]::TEXT[], 0)
ON CONFLICT (tool_name) DO NOTHING;

CREATE TABLE outbox_events (
    id BIGSERIAL PRIMARY KEY,
    aggregate_id UUID NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
    topic TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PUBLISHED', 'DEAD_LETTER')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_outbox_pending
    ON outbox_events (next_attempt_at, id)
    WHERE status = 'PENDING';

CREATE TABLE otel_spans (
    seq_id BIGSERIAL PRIMARY KEY,
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    parent_span_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    service_name TEXT NOT NULL,
    status_code TEXT NOT NULL DEFAULT 'OK',
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    start_time_ns BIGINT NOT NULL,
    duration_ns BIGINT NOT NULL CHECK (duration_ns >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_otel_spans_trace
    ON otel_spans (trace_id, start_time_ns);

CREATE UNIQUE INDEX IF NOT EXISTS uq_otel_spans_trace_span
    ON otel_spans (trace_id, span_id);

CREATE OR REPLACE FUNCTION enforce_otel_spans_ring_buffer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    cutoff_seq_id BIGINT;
BEGIN
    SELECT seq_id
    INTO cutoff_seq_id
    FROM otel_spans
    ORDER BY seq_id DESC
    OFFSET 5000
    LIMIT 1;

    IF cutoff_seq_id IS NOT NULL THEN
        DELETE FROM otel_spans WHERE seq_id <= cutoff_seq_id;
    END IF;

    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_otel_spans_ring_buffer
    AFTER INSERT ON otel_spans
    FOR EACH STATEMENT
    EXECUTE FUNCTION enforce_otel_spans_ring_buffer();

CREATE TABLE chaos_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    preset TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    passed BOOLEAN NOT NULL,
    verdict JSONB NOT NULL,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_chaos_runs_created_desc
    ON chaos_runs (created_at DESC);
