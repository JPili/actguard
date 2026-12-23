package store

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JPili/actguard/internal/otel"
	"github.com/google/uuid"
)

const otelRingCap = 5000

// MemStore is an in-memory Store implementation enforcing identical invariants to PgStore for unit tests.
type MemStore struct {
	mu          sync.Mutex
	actions     map[string]*Action
	byIdemKey   map[string]string
	order       []string
	transitions []ActionTransition
	transSeq    int64
	outbox      []OutboxEvent
	outboxSeq   int64
	webhooks    map[string]memWebhook
	policies    map[string]McpPolicy
	spans       []OtelSpanRecord
	spanSeq     int64
	chaosRuns   []ChaosRun
	idleReaper  atomic.Bool
}

// SetIdleReaper toggles whether background ticker reaping is active.
// When false (default), expired leases are reaped lazily on store operations.
func (m *MemStore) SetIdleReaper(enabled bool) {
	m.idleReaper.Store(enabled)
}

type memWebhook struct {
	payloadSHA string
	actionID   string
}

// NewMemStore initializes an in-memory store with seeded default MCP policies matching 001_init.up.sql.
func NewMemStore() *MemStore {
	now := time.Now().UTC()
	return &MemStore{
		actions:   make(map[string]*Action),
		byIdemKey: make(map[string]string),
		webhooks:  make(map[string]memWebhook),
		policies: map[string]McpPolicy{
			"orders.lookup":  {ToolName: "orders.lookup", RiskTier: RiskReadAuto, AllowedArgKeys: []string{"order_id", "tenant_id"}, MaxAmountCents: 0, UpdatedAt: now},
			"ledger.balance": {ToolName: "ledger.balance", RiskTier: RiskReadAuto, AllowedArgKeys: []string{"account_id", "currency"}, MaxAmountCents: 0, UpdatedAt: now},
			"stripe.refund":  {ToolName: "stripe.refund", RiskTier: RiskWriteApprovalRequired, AllowedArgKeys: []string{"charge_id", "payment_intent", "amount_cents", "currency", "reason"}, MaxAmountCents: 500000, UpdatedAt: now},
			"orders.cancel":  {ToolName: "orders.cancel", RiskTier: RiskWriteApprovalRequired, AllowedArgKeys: []string{"order_id", "reason"}, MaxAmountCents: 0, UpdatedAt: now},
			"shell.exec":     {ToolName: "shell.exec", RiskTier: RiskBlocked, AllowedArgKeys: []string{}, MaxAmountCents: 0, UpdatedAt: now},
			"db.drop":        {ToolName: "db.drop", RiskTier: RiskBlocked, AllowedArgKeys: []string{}, MaxAmountCents: 0, UpdatedAt: now},
		},
	}
}

func (m *MemStore) Ping(context.Context) error { return nil }
func (m *MemStore) Close()                    {}

func cloneAction(a *Action) *Action {
	if a == nil {
		return nil
	}
	cp := *a
	if a.ApproverID != nil {
		v := *a.ApproverID
		cp.ApproverID = &v
	}
	if a.LeaseOwner != nil {
		v := *a.LeaseOwner
		cp.LeaseOwner = &v
	}
	if a.LeaseExpiresAt != nil {
		v := *a.LeaseExpiresAt
		cp.LeaseExpiresAt = &v
	}
	if a.ExternalRefID != nil {
		v := *a.ExternalRefID
		cp.ExternalRefID = &v
	}
	if a.LastError != nil {
		v := *a.LastError
		cp.LastError = &v
	}
	if a.CompletedAt != nil {
		v := *a.CompletedAt
		cp.CompletedAt = &v
	}
	if len(a.Payload) > 0 {
		cp.Payload = append(json.RawMessage(nil), a.Payload...)
	}
	if len(a.RollbackDelta) > 0 {
		cp.RollbackDelta = append(json.RawMessage(nil), a.RollbackDelta...)
	}
	return &cp
}

func (m *MemStore) SubmitAction(_ context.Context, in SubmitActionInput) (*Action, bool, error) {
	in = normalizeSubmitInput(in)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	return m.submitLocked(in)
}

func (m *MemStore) submitLocked(in SubmitActionInput) (*Action, bool, error) {
	if existingID, ok := m.byIdemKey[in.IdempotencyKey]; ok {
		return cloneAction(m.actions[existingID]), true, nil
	}
	now := time.Now().UTC()
	state, leaseOwner, leaseExp, attempts := initialStateForSubmit(in)
	a := &Action{
		ID:             uuid.NewString(),
		IdempotencyKey: in.IdempotencyKey,
		TenantID:       in.TenantID,
		ActionType:     in.ActionType,
		TargetResource: in.TargetResource,
		Payload:        append(json.RawMessage(nil), in.PayloadJSON...),
		AmountCents:    in.AmountCents,
		Currency:       in.Currency,
		State:          state,
		RiskTier:       in.RiskTier,
		RequesterID:    in.RequesterID,
		LeaseOwner:     leaseOwner,
		LeaseExpiresAt: leaseExp,
		AttemptCount:   attempts,
		TraceID:        in.TraceID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.actions[a.ID] = a
	m.byIdemKey[in.IdempotencyKey] = a.ID
	m.order = append(m.order, a.ID)
	m.addTransitionLocked(a.ID, "", a.State, in.RequesterID, "submitted", in.TraceID, now)
	return cloneAction(a), false, nil
}

func (m *MemStore) GetAction(_ context.Context, actionID string) (*Action, []ActionTransition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	a, ok := m.actions[actionID]
	if !ok {
		return nil, nil, ErrNotFound
	}
	var tr []ActionTransition
	for _, t := range m.transitions {
		if t.ActionID == actionID {
			tr = append(tr, t)
		}
	}
	return cloneAction(a), tr, nil
}

func (m *MemStore) ApproveAction(_ context.Context, actionID, approverID, comment, traceID string) (*Action, error) {
	return m.review(actionID, approverID, StateApproved, comment, traceID)
}

func (m *MemStore) RejectAction(_ context.Context, actionID, approverID, reason, traceID string) (*Action, error) {
	return m.review(actionID, approverID, StateRejected, reason, traceID)
}

func (m *MemStore) review(actionID, approverID, targetState, reason, traceID string) (*Action, error) {
	if approverID == "" {
		return nil, ErrFourEyesViolation
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	a, ok := m.actions[actionID]
	if !ok {
		return nil, ErrNotFound
	}
	if a.State != StatePendingApproval {
		return nil, ErrInvalidStateTransition
	}
	if a.RequesterID == approverID {
		return nil, ErrFourEyesViolation
	}
	now := time.Now().UTC()
	prev := a.State
	a.State = targetState
	ap := approverID
	a.ApproverID = &ap
	a.UpdatedAt = now
	m.addTransitionLocked(a.ID, prev, targetState, approverID, reason, traceID, now)
	if targetState == StateRejected {
		m.addOutboxLocked(a.ID, "actguard.actions", "action.rejected", a.Payload, now)
	}
	return cloneAction(a), nil
}

func (m *MemStore) ClaimRunnable(_ context.Context, workerID string, leaseTTL time.Duration) (*Action, error) {
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	for _, id := range m.order {
		a := m.actions[id]
		if a.State == StateQueued || a.State == StateApproved {
			return m.claimLocked(a, workerID, leaseTTL), nil
		}
	}
	return nil, ErrNoRunnableAction
}

func (m *MemStore) ClaimActionByID(_ context.Context, actionID, workerID string, leaseTTL time.Duration) (*Action, error) {
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	a, ok := m.actions[actionID]
	if !ok || (a.State != StateQueued && a.State != StateApproved) {
		return nil, ErrNoRunnableAction
	}
	return m.claimLocked(a, workerID, leaseTTL), nil
}

func (m *MemStore) claimLocked(a *Action, workerID string, leaseTTL time.Duration) *Action {
	now := time.Now().UTC()
	prev := a.State
	a.State = StateInFlight
	lo := workerID
	a.LeaseOwner = &lo
	exp := now.Add(leaseTTL)
	a.LeaseExpiresAt = &exp
	a.AttemptCount++
	a.UpdatedAt = now
	m.addTransitionLocked(a.ID, prev, StateInFlight, workerID, "lease_claimed", a.TraceID, now)
	return cloneAction(a)
}

func (m *MemStore) ReapExpiredLeases(_ context.Context, actorID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reapExpiredLeasesLocked(actorID), nil
}

func (m *MemStore) reapExpiredLeasesLocked(actorID string) int {
	if actorID == "" {
		actorID = "lease-reaper"
	}
	now := time.Now().UTC()
	count := 0
	for _, id := range m.order {
		a := m.actions[id]
		if a.State == StateInFlight && a.LeaseExpiresAt != nil && a.LeaseExpiresAt.Before(now) {
			a.State = StateNeedsReconciliation
			a.LeaseOwner = nil
			a.LeaseExpiresAt = nil
			if a.LastError == nil {
				msg := "lease expired during execution"
				a.LastError = &msg
			}
			a.UpdatedAt = now
			m.addTransitionLocked(a.ID, StateInFlight, StateNeedsReconciliation, actorID, "lease_expired_reaped", a.TraceID, now)
			count++
		}
	}
	return count
}

func (m *MemStore) ExpireLeaseForTest(_ context.Context, actionID string, expiredAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[actionID]
	if !ok || a.State != StateInFlight {
		return ErrInvalidStateTransition
	}
	t := expiredAt.UTC()
	a.LeaseExpiresAt = &t
	a.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemStore) CompleteAction(_ context.Context, in CompleteInput) (*Action, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[in.ActionID]
	if !ok || a.State != StateInFlight || a.LeaseOwner == nil || *a.LeaseOwner != in.LeaseOwner || a.AttemptCount != in.AttemptCount {
		return nil, ErrLeaseLost
	}
	now := time.Now().UTC()
	a.State = StateCompleted
	if in.ExternalRefID != "" {
		v := in.ExternalRefID
		a.ExternalRefID = &v
	}
	if len(in.RollbackDeltaJSON) > 0 {
		a.RollbackDelta = append(json.RawMessage(nil), in.RollbackDeltaJSON...)
	}
	a.LeaseOwner = nil
	a.LeaseExpiresAt = nil
	a.CompletedAt = &now
	a.UpdatedAt = now
	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = a.TraceID
	}
	m.addTransitionLocked(a.ID, StateInFlight, StateCompleted, actor, "completed", traceID, now)
	m.addOutboxLocked(a.ID, "actguard.actions", "action.completed", a.Payload, now)
	return cloneAction(a), nil
}

func (m *MemStore) FailAction(_ context.Context, in FailInput) (*Action, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[in.ActionID]
	if !ok || a.State != StateInFlight || a.LeaseOwner == nil || *a.LeaseOwner != in.LeaseOwner || a.AttemptCount != in.AttemptCount {
		return nil, ErrLeaseLost
	}
	now := time.Now().UTC()
	a.State = StateFailed
	msg := in.LastError
	a.LastError = &msg
	a.LeaseOwner = nil
	a.LeaseExpiresAt = nil
	a.UpdatedAt = now
	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = a.TraceID
	}
	m.addTransitionLocked(a.ID, StateInFlight, StateFailed, actor, in.LastError, traceID, now)
	m.addOutboxLocked(a.ID, "actguard.actions", "action.failed", a.Payload, now)
	return cloneAction(a), nil
}

func (m *MemStore) MarkNeedsReconciliation(_ context.Context, in NeedsReconciliationInput) (*Action, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[in.ActionID]
	if !ok || a.State != StateInFlight || a.LeaseOwner == nil || *a.LeaseOwner != in.LeaseOwner || a.AttemptCount != in.AttemptCount {
		return nil, ErrLeaseLost
	}
	now := time.Now().UTC()
	a.State = StateNeedsReconciliation
	msg := in.LastError
	a.LastError = &msg
	a.LeaseOwner = nil
	a.LeaseExpiresAt = nil
	a.UpdatedAt = now
	actor := in.ActorID
	if actor == "" {
		actor = in.LeaseOwner
	}
	traceID := in.TraceID
	if traceID == "" {
		traceID = a.TraceID
	}
	m.addTransitionLocked(a.ID, StateInFlight, StateNeedsReconciliation, actor, in.LastError, traceID, now)
	return cloneAction(a), nil
}

func (m *MemStore) ReconcileAction(_ context.Context, actionID, resolution, externalRefID, actorID, traceID string) (*Action, error) {
	if actorID == "" {
		actorID = "operator"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}
	a, ok := m.actions[actionID]
	if !ok {
		return nil, ErrNotFound
	}
	if a.State != StateNeedsReconciliation {
		return nil, ErrInvalidStateTransition
	}
	now := time.Now().UTC()
	var targetState, topic, eventType string
	var delta []byte
	switch resolution {
	case ReconcileCommitExternal:
		targetState = StateCompleted
		topic = "actguard.actions"
		eventType = "action.reconciled_commit"
		if len(a.RollbackDelta) == 0 {
			delta, _ = json.Marshal(map[string]any{
				"compensating_action": "reverse_" + a.ActionType,
				"target_resource":     a.TargetResource,
				"before":              map[string]any{"state": StateNeedsReconciliation},
				"after":               map[string]any{"state": StateCompleted, "external_ref_id": externalRefID},
			})
		} else {
			delta = a.RollbackDelta
		}
		if a.CompletedAt == nil {
			a.CompletedAt = &now
		}
	case ReconcileAbortSafe:
		targetState = StateRolledBack
		topic = "actguard.rollbacks"
		eventType = "action.reconciled_abort"
		delta, _ = json.Marshal(map[string]any{
			"compensating_action": "abort_uncommitted",
			"target_resource":     a.TargetResource,
			"before":              nil,
			"after":               map[string]any{"aborted": true},
		})
	default:
		return nil, ErrInvalidStateTransition
	}
	if externalRefID != "" {
		v := externalRefID
		a.ExternalRefID = &v
	}
	a.State = targetState
	a.RollbackDelta = delta
	a.UpdatedAt = now
	if traceID == "" {
		traceID = a.TraceID
	}
	m.addTransitionLocked(a.ID, StateNeedsReconciliation, targetState, actorID, "reconcile:"+resolution, traceID, now)
	m.addOutboxLocked(a.ID, topic, eventType, delta, now)
	return cloneAction(a), nil
}

func (m *MemStore) RollbackAction(_ context.Context, actionID, actorID, reason, traceID string) (*Action, error) {
	if actorID == "" {
		actorID = "operator"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.actions[actionID]
	if !ok {
		return nil, ErrNotFound
	}
	if a.State == StateRolledBack {
		return nil, ErrAlreadyRolledBack
	}
	if a.State != StateCompleted && a.State != StateNeedsReconciliation {
		return nil, ErrInvalidStateTransition
	}
	now := time.Now().UTC()
	var delta []byte
	if a.State == StateNeedsReconciliation && len(a.RollbackDelta) == 0 {
		delta, _ = json.Marshal(map[string]any{
			"compensating_action": "abort_uncommitted",
			"before":              nil,
			"after":               map[string]any{"aborted": true},
		})
	} else if len(a.RollbackDelta) > 0 {
		delta = a.RollbackDelta
	} else {
		delta, _ = json.Marshal(map[string]any{
			"compensating_action": "compensate_" + a.ActionType,
			"target_resource":     a.TargetResource,
			"before":              map[string]any{"state": a.State},
			"after":               map[string]any{"state": StateRolledBack, "reason": reason},
		})
	}
	prev := a.State
	a.State = StateRolledBack
	a.RollbackDelta = delta
	a.UpdatedAt = now
	if traceID == "" {
		traceID = a.TraceID
	}
	m.addTransitionLocked(a.ID, prev, StateRolledBack, actorID, reason, traceID, now)
	m.addOutboxLocked(a.ID, "actguard.rollbacks", "action.rolled_back", delta, now)
	return cloneAction(a), nil
}

func (m *MemStore) RecordWebhookEvent(_ context.Context, in WebhookEventInput) (*WebhookEventResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := in.Provider + ":" + in.EventID
	if existing, ok := m.webhooks[key]; ok {
		if existing.payloadSHA != in.PayloadSHA256 {
			return nil, ErrPayloadMismatch
		}
		var act *Action
		if existing.actionID != "" {
			act = cloneAction(m.actions[existing.actionID])
		}
		return &WebhookEventResult{
			Disposition:  WebhookDuplicate,
			Action:       act,
			Deduplicated: true,
		}, nil
	}
	var created *Action
	var actionID string
	if in.ActionInput != nil {
		ai := normalizeSubmitInput(*in.ActionInput)
		a, _, err := m.submitLocked(ai)
		if err != nil {
			return nil, err
		}
		created = a
		actionID = a.ID
	}
	m.webhooks[key] = memWebhook{payloadSHA: in.PayloadSHA256, actionID: actionID}
	return &WebhookEventResult{
		Disposition:  WebhookAccepted,
		Action:       created,
		Deduplicated: false,
	}, nil
}

func (m *MemStore) LookupMcpPolicy(_ context.Context, toolName string) (*McpPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[toolName]
	if !ok {
		return nil, ErrNotFound
	}
	cp := p
	cp.AllowedArgKeys = append([]string(nil), p.AllowedArgKeys...)
	return &cp, nil
}

func (m *MemStore) InsertOtelSpans(_ context.Context, spans []otel.Span) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, s := range spans {
		m.spanSeq++
		rec := OtelSpanRecord{
			SeqID:        strconv.FormatInt(m.spanSeq, 10),
			TraceID:      s.TraceID,
			SpanID:       s.SpanID,
			ParentSpanID: s.ParentSpanID,
			Name:         s.Name,
			ServiceName:  s.ServiceName,
			StatusCode:   s.StatusCode,
			Attributes:   otel.RedactAttributes(s.Attributes),
			StartTimeNs:  strconv.FormatInt(s.StartTimeNs, 10),
			DurationNs:   strconv.FormatInt(s.DurationNs, 10),
			CreatedAt:    now,
		}
		m.spans = append(m.spans, rec)
	}
	if len(m.spans) > otelRingCap {
		m.spans = m.spans[len(m.spans)-otelRingCap:]
	}
	return nil
}

func (m *MemStore) GetSnapshot(_ context.Context, limit int) (*Snapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.idleReaper.Load() {
		m.reapExpiredLeasesLocked("lazy-reaper")
	}

	snap := &Snapshot{
		Actions:      make([]Action, 0),
		OutboxEvents: make([]OutboxEvent, 0),
		OtelSpans:    make([]OtelSpanRecord, 0),
		ChaosRuns:    make([]ChaosRun, 0),
		GeneratedAt:  time.Now().UTC(),
	}
	snap.Metrics.TotalActions = int32(len(m.order))
	for _, id := range m.order {
		switch m.actions[id].State {
		case StateInFlight:
			snap.Metrics.InFlight++
		case StateNeedsReconciliation:
			snap.Metrics.NeedsReconciliation++
		case StateCompleted:
			snap.Metrics.Completed++
		case StateRejected:
			snap.Metrics.Rejected++
		}
	}

	for i := len(m.order) - 1; i >= 0 && len(snap.Actions) < limit; i-- {
		snap.Actions = append(snap.Actions, *cloneAction(m.actions[m.order[i]]))
	}
	for i := len(m.outbox) - 1; i >= 0 && len(snap.OutboxEvents) < limit; i-- {
		snap.OutboxEvents = append(snap.OutboxEvents, m.outbox[i])
	}
	for i := len(m.spans) - 1; i >= 0 && len(snap.OtelSpans) < limit; i-- {
		snap.OtelSpans = append(snap.OtelSpans, m.spans[i])
	}
	for i := len(m.chaosRuns) - 1; i >= 0 && len(snap.ChaosRuns) < limit; i-- {
		snap.ChaosRuns = append(snap.ChaosRuns, m.chaosRuns[i])
	}
	return snap, nil
}

func (m *MemStore) QueryTraces(_ context.Context, traceID string) ([]OtelSpanRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]OtelSpanRecord, 0)
	for _, sp := range m.spans {
		if sp.TraceID == traceID {
			out = append(out, sp)
		}
	}
	return out, nil
}

func (m *MemStore) InsertChaosRun(_ context.Context, run ChaosRun) (*ChaosRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run.ID = uuid.NewString()
	run.CreatedAt = time.Now().UTC()
	if len(run.Verdict) == 0 {
		run.Verdict = json.RawMessage(`{}`)
	}
	m.chaosRuns = append(m.chaosRuns, run)
	cp := run
	return &cp, nil
}

func (m *MemStore) PublishPendingOutbox(_ context.Context, limit int) ([]OutboxEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var published []OutboxEvent
	for i := range m.outbox {
		if len(published) >= limit {
			break
		}
		if m.outbox[i].Status == OutboxPending && !m.outbox[i].NextAttemptAt.After(now) {
			m.outbox[i].Status = OutboxPublished
			m.outbox[i].Attempts++
			t := now
			m.outbox[i].PublishedAt = &t
			published = append(published, m.outbox[i])
		}
	}
	return published, nil
}

func (m *MemStore) addTransitionLocked(actionID, fromState, toState, actorID, reason, traceID string, now time.Time) {
	m.transSeq++
	m.transitions = append(m.transitions, ActionTransition{
		ID:        strconv.FormatInt(m.transSeq, 10),
		ActionID:  actionID,
		FromState: fromState,
		ToState:   toState,
		ActorID:   actorID,
		Reason:    reason,
		TraceID:   traceID,
		CreatedAt: now,
	})
}

func (m *MemStore) addOutboxLocked(aggregateID, topic, eventType string, payload []byte, now time.Time) {
	m.outboxSeq++
	m.outbox = append(m.outbox, OutboxEvent{
		ID:            strconv.FormatInt(m.outboxSeq, 10),
		AggregateID:   aggregateID,
		Topic:         topic,
		EventType:     eventType,
		Payload:       append(json.RawMessage(nil), payload...),
		Status:        OutboxPending,
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
	})
}
