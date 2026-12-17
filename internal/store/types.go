package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/JPili/actguard/internal/otel"
)

var (
	ErrNotFound               = errors.New("not found")
	ErrFourEyesViolation      = errors.New("four_eyes_violation")
	ErrInvalidStateTransition = errors.New("invalid_state_transition")
	ErrAlreadyRolledBack      = errors.New("already_rolled_back")
	ErrLeaseLost              = errors.New("lease_lost")
	ErrNoRunnableAction       = errors.New("no_runnable_action")
	ErrPayloadMismatch        = errors.New("idempotency_payload_mismatch")
)

const (
	StateQueued              = "QUEUED"
	StatePendingApproval     = "PENDING_APPROVAL"
	StateApproved            = "APPROVED"
	StateRejected            = "REJECTED"
	StateInFlight            = "IN_FLIGHT"
	StateCompleted           = "COMPLETED"
	StateFailed              = "FAILED"
	StateNeedsReconciliation = "NEEDS_RECONCILIATION"
	StateRolledBack          = "ROLLED_BACK"

	RiskReadAuto              = "READ_AUTO"
	RiskWriteApprovalRequired = "WRITE_APPROVAL_REQUIRED"
	RiskBlocked               = "BLOCKED"

	ReconcileCommitExternal = "COMMIT_EXTERNAL"
	ReconcileAbortSafe      = "ABORT_SAFE"

	OutboxPending    = "PENDING"
	OutboxPublished  = "PUBLISHED"
	OutboxDeadLetter = "DEAD_LETTER"

	WebhookAccepted  = "ACCEPTED"
	WebhookDuplicate = "DUPLICATE"
	WebhookRejected  = "REJECTED"
)

type Action struct {
	ID             string          `json:"id"`
	IdempotencyKey string          `json:"idempotency_key"`
	TenantID       string          `json:"tenant_id"`
	ActionType     string          `json:"action_type"`
	TargetResource string          `json:"target_resource"`
	Payload        json.RawMessage `json:"payload"`
	RollbackDelta  json.RawMessage `json:"rollback_delta,omitempty"`
	AmountCents    int64           `json:"amount_cents"`
	Currency       string          `json:"currency"`
	State          string          `json:"state"`
	RiskTier       string          `json:"risk_tier"`
	RequesterID    string          `json:"requester_id"`
	ApproverID     *string         `json:"approver_id,omitempty"`
	LeaseOwner     *string         `json:"lease_owner,omitempty"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at,omitempty"`
	AttemptCount   int32           `json:"attempt_count"`
	ExternalRefID  *string         `json:"external_ref_id,omitempty"`
	LastError      *string         `json:"last_error,omitempty"`
	TraceID        string          `json:"trace_id"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	CompletedAt    *time.Time      `json:"completed_at,omitempty"`
}

type ActionTransition struct {
	ID        string    `json:"id"`
	ActionID  string    `json:"action_id"`
	FromState string    `json:"from_state,omitempty"`
	ToState   string    `json:"to_state"`
	ActorID   string    `json:"actor_id"`
	Reason    string    `json:"reason"`
	TraceID   string    `json:"trace_id"`
	CreatedAt time.Time `json:"created_at"`
}

type OutboxEvent struct {
	ID            string          `json:"id"`
	AggregateID   string          `json:"aggregate_id"`
	Topic         string          `json:"topic"`
	EventType     string          `json:"event_type"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	Status        string          `json:"status"`
	Attempts      int32           `json:"attempts"`
	NextAttemptAt time.Time       `json:"next_attempt_at"`
	PublishedAt   *time.Time      `json:"published_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

type OtelSpanRecord struct {
	SeqID        string         `json:"seq_id"`
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id"`
	Name         string         `json:"name"`
	ServiceName  string         `json:"service_name"`
	StatusCode   string         `json:"status_code"`
	Attributes   map[string]any `json:"attributes"`
	StartTimeNs  string         `json:"start_time_ns"`
	DurationNs   string         `json:"duration_ns"`
	CreatedAt    time.Time      `json:"created_at,omitempty"`
}

type ChaosRun struct {
	ID         string          `json:"id"`
	Preset     string          `json:"preset"`
	TraceID    string          `json:"trace_id"`
	Passed     bool            `json:"passed"`
	Verdict    json.RawMessage `json:"verdict"`
	DurationMs int32           `json:"duration_ms"`
	CreatedAt  time.Time       `json:"created_at"`
}

type SnapshotMetrics struct {
	TotalActions        int32 `json:"total_actions"`
	InFlight            int32 `json:"in_flight"`
	NeedsReconciliation int32 `json:"needs_reconciliation"`
	Completed           int32 `json:"completed"`
	Rejected            int32 `json:"rejected"`
}

type Snapshot struct {
	Actions      []Action         `json:"actions"`
	OutboxEvents []OutboxEvent    `json:"outbox_events"`
	OtelSpans    []OtelSpanRecord `json:"otel_spans"`
	ChaosRuns    []ChaosRun       `json:"chaos_runs"`
	Metrics      SnapshotMetrics  `json:"metrics"`
	GeneratedAt  time.Time        `json:"generated_at"`
}

type McpPolicy struct {
	ToolName       string    `json:"tool_name"`
	RiskTier       string    `json:"risk_tier"`
	AllowedArgKeys []string  `json:"allowed_arg_keys"`
	MaxAmountCents int64     `json:"max_amount_cents"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type SubmitActionInput struct {
	IdempotencyKey  string
	TenantID        string
	ActionType      string
	TargetResource  string
	PayloadJSON     json.RawMessage
	AmountCents     int64
	Currency        string
	RequireApproval bool
	RiskTier        string
	RequesterID     string
	TraceID         string
	StartInFlight   bool
	LeaseOwner      string
	LeaseTTL        time.Duration
}

type CompleteInput struct {
	ActionID          string
	LeaseOwner        string
	AttemptCount      int32
	ExternalRefID     string
	RollbackDeltaJSON json.RawMessage
	ActorID           string
	TraceID           string
}

type FailInput struct {
	ActionID     string
	LeaseOwner   string
	AttemptCount int32
	LastError    string
	ActorID      string
	TraceID      string
}

type NeedsReconciliationInput struct {
	ActionID     string
	LeaseOwner   string
	AttemptCount int32
	LastError    string
	ActorID      string
	TraceID      string
}

type WebhookEventInput struct {
	Provider           string
	EventID            string
	EventType          string
	SignatureTimestamp time.Time
	PayloadSHA256      string
	PayloadJSON        json.RawMessage
	ActionInput        *SubmitActionInput
}

type WebhookEventResult struct {
	Disposition  string
	Action       *Action
	Deduplicated bool
}

// Store defines the persistence contract for ActGuard's state machine, leases, outbox, and OTel ring buffer.
type Store interface {
	otel.SpanSink

	Ping(ctx context.Context) error
	Close()

	SubmitAction(ctx context.Context, in SubmitActionInput) (*Action, bool, error)
	GetAction(ctx context.Context, actionID string) (*Action, []ActionTransition, error)
	ApproveAction(ctx context.Context, actionID, approverID, comment, traceID string) (*Action, error)
	RejectAction(ctx context.Context, actionID, approverID, reason, traceID string) (*Action, error)

	ClaimRunnable(ctx context.Context, workerID string, leaseTTL time.Duration) (*Action, error)
	ClaimActionByID(ctx context.Context, actionID, workerID string, leaseTTL time.Duration) (*Action, error)
	ReapExpiredLeases(ctx context.Context, actorID string) (int, error)
	ExpireLeaseForTest(ctx context.Context, actionID string, expiredAt time.Time) error

	CompleteAction(ctx context.Context, in CompleteInput) (*Action, error)
	FailAction(ctx context.Context, in FailInput) (*Action, error)
	MarkNeedsReconciliation(ctx context.Context, in NeedsReconciliationInput) (*Action, error)

	ReconcileAction(ctx context.Context, actionID, resolution, externalRefID, actorID, traceID string) (*Action, error)
	RollbackAction(ctx context.Context, actionID, actorID, reason, traceID string) (*Action, error)

	RecordWebhookEvent(ctx context.Context, in WebhookEventInput) (*WebhookEventResult, error)
	LookupMcpPolicy(ctx context.Context, toolName string) (*McpPolicy, error)

	GetSnapshot(ctx context.Context, limit int) (*Snapshot, error)
	QueryTraces(ctx context.Context, traceID string) ([]OtelSpanRecord, error)
	InsertChaosRun(ctx context.Context, run ChaosRun) (*ChaosRun, error)
	PublishPendingOutbox(ctx context.Context, limit int) ([]OutboxEvent, error)
}
