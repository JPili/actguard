package api

import (
	"context"
	"encoding/json"
	"errors"

	"connectrpc.com/connect/v2"
	actguardv1 "github.com/JPili/actguard/gen/go/actguard/v1"
	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/chaos"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type connectHandler struct {
	deps Dependencies
}

func requireConnectRole(ctx context.Context, roles ...auth.Role) (auth.Actor, error) {
	actor, ok := auth.ActorFromContext(ctx)
	if !ok || !actor.HasRole(roles...) {
		return auth.Actor{}, connect.NewError(connect.CodePermissionDenied, "forbidden")
	}
	return actor, nil
}

func (h *connectHandler) SubmitAction(ctx context.Context, req *actguardv1.SubmitActionRequest) (*actguardv1.SubmitActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleOperator); err != nil {
		return nil, err
	}
	if req.GetIdempotencyKey() == "" || req.GetActionType() == "" || req.GetTargetResource() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "missing required fields")
	}
	if req.GetAmountCents() < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid_amount_cents")
	}
	payload := json.RawMessage(req.GetPayloadJson())
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	} else if !json.Valid(payload) {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid_payload_json")
	}
	requester := resolveActorID(ctx, h.deps.Auth, req.GetRequesterId())
	traceID := otel.EnsureTraceID(ctx)
	act, dedup, err := h.deps.Store.SubmitAction(ctx, store.SubmitActionInput{
		IdempotencyKey:  req.GetIdempotencyKey(),
		TenantID:        req.GetTenantId(),
		ActionType:      req.GetActionType(),
		TargetResource:  req.GetTargetResource(),
		PayloadJSON:     payload,
		AmountCents:     req.GetAmountCents(),
		Currency:        req.GetCurrency(),
		RequireApproval: req.GetRequireApproval(),
		RequesterID:     requester,
		TraceID:         traceID,
		LeaseOwner:      h.deps.WorkerID,
	})
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	return &actguardv1.SubmitActionResponse{
		Action:       toProtoAction(act),
		Deduplicated: dedup,
	}, nil
}

func (h *connectHandler) GetAction(ctx context.Context, req *actguardv1.GetActionRequest) (*actguardv1.GetActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleViewer, auth.RoleOperator, auth.RoleApprover); err != nil {
		return nil, err
	}
	act, transitions, err := h.deps.Store.GetAction(ctx, req.GetActionId())
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	pbTrans := make([]*actguardv1.ActionTransition, 0, len(transitions))
	for _, t := range transitions {
		pbTrans = append(pbTrans, &actguardv1.ActionTransition{
			Id:        t.ID,
			ActionId:  t.ActionID,
			FromState: t.FromState,
			ToState:   t.ToState,
			ActorId:   t.ActorID,
			Reason:    t.Reason,
			TraceId:   t.TraceID,
			CreatedAt: timestamppb.New(t.CreatedAt),
		})
	}
	return &actguardv1.GetActionResponse{
		Action:      toProtoAction(act),
		Transitions: pbTrans,
	}, nil
}

func (h *connectHandler) ApproveAction(ctx context.Context, req *actguardv1.ApproveActionRequest) (*actguardv1.ApproveActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleApprover); err != nil {
		return nil, err
	}
	approverID := resolveActorID(ctx, h.deps.Auth, req.GetApproverId())
	act, err := h.deps.Store.ApproveAction(ctx, req.GetActionId(), approverID, req.GetComment(), otel.EnsureTraceID(ctx))
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	return &actguardv1.ApproveActionResponse{Action: toProtoAction(act)}, nil
}

func (h *connectHandler) RejectAction(ctx context.Context, req *actguardv1.RejectActionRequest) (*actguardv1.RejectActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleApprover); err != nil {
		return nil, err
	}
	approverID := resolveActorID(ctx, h.deps.Auth, req.GetApproverId())
	act, err := h.deps.Store.RejectAction(ctx, req.GetActionId(), approverID, req.GetReason(), otel.EnsureTraceID(ctx))
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	return &actguardv1.RejectActionResponse{Action: toProtoAction(act)}, nil
}

func (h *connectHandler) ReconcileAction(ctx context.Context, req *actguardv1.ReconcileActionRequest) (*actguardv1.ReconcileActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleOperator); err != nil {
		return nil, err
	}
	actorID := resolveActorID(ctx, h.deps.Auth, req.GetActorId())
	res := store.ReconcileAbortSafe
	if req.GetResolution() == actguardv1.ReconcileResolution_RECONCILE_RESOLUTION_COMMIT_EXTERNAL {
		res = store.ReconcileCommitExternal
	}
	traceID := otel.EnsureTraceID(ctx)
	act, err := h.deps.Store.ReconcileAction(ctx, req.GetActionId(), res, req.GetExternalRefId(), actorID, traceID)
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	recordVeriLedgerPostCommit(ctx, h.deps.VeriLedger, act, traceID)
	return &actguardv1.ReconcileActionResponse{Action: toProtoAction(act)}, nil
}

func (h *connectHandler) RollbackAction(ctx context.Context, req *actguardv1.RollbackActionRequest) (*actguardv1.RollbackActionResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleOperator); err != nil {
		return nil, err
	}
	actorID := resolveActorID(ctx, h.deps.Auth, req.GetActorId())
	traceID := otel.EnsureTraceID(ctx)
	act, err := h.deps.Store.RollbackAction(ctx, req.GetActionId(), actorID, req.GetReason(), traceID)
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	recordVeriLedgerPostCommit(ctx, h.deps.VeriLedger, act, traceID)
	return &actguardv1.RollbackActionResponse{Action: toProtoAction(act)}, nil
}

func (h *connectHandler) GetSnapshot(ctx context.Context, req *actguardv1.GetSnapshotRequest) (*actguardv1.GetSnapshotResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleViewer, auth.RoleOperator, auth.RoleApprover); err != nil {
		return nil, err
	}
	snap, err := h.deps.Store.GetSnapshot(ctx, int(req.GetLimit()))
	if err != nil {
		return nil, mapConnectStoreErr(err)
	}
	resp := &actguardv1.GetSnapshotResponse{
		Metrics: &actguardv1.SnapshotMetrics{
			TotalActions:        snap.Metrics.TotalActions,
			InFlight:            snap.Metrics.InFlight,
			NeedsReconciliation: snap.Metrics.NeedsReconciliation,
			Completed:           snap.Metrics.Completed,
			Rejected:            snap.Metrics.Rejected,
		},
		GeneratedAt: timestamppb.New(snap.GeneratedAt),
	}
	for i := range snap.Actions {
		resp.Actions = append(resp.Actions, toProtoAction(&snap.Actions[i]))
	}
	for _, ev := range snap.OutboxEvents {
		pbEv := &actguardv1.OutboxEvent{
			Id:            ev.ID,
			AggregateId:   ev.AggregateID,
			Topic:         ev.Topic,
			EventType:     ev.EventType,
			PayloadJson:   string(ev.Payload),
			Status:        ev.Status,
			Attempts:      ev.Attempts,
			NextAttemptAt: timestamppb.New(ev.NextAttemptAt),
			CreatedAt:     timestamppb.New(ev.CreatedAt),
		}
		if ev.PublishedAt != nil {
			pbEv.PublishedAt = timestamppb.New(*ev.PublishedAt)
		}
		resp.OutboxEvents = append(resp.OutboxEvents, pbEv)
	}
	for _, sp := range snap.OtelSpans {
		attrsStruct, _ := structpb.NewStruct(sp.Attributes)
		resp.OtelSpans = append(resp.OtelSpans, &actguardv1.OtelSpan{
			SeqId:        sp.SeqID,
			TraceId:      sp.TraceID,
			SpanId:       sp.SpanID,
			ParentSpanId: sp.ParentSpanID,
			Name:         sp.Name,
			ServiceName:  sp.ServiceName,
			StatusCode:   sp.StatusCode,
			Attributes:   attrsStruct,
			StartTimeNs:  sp.StartTimeNs,
			DurationNs:   sp.DurationNs,
			CreatedAt:    timestamppb.New(sp.CreatedAt),
		})
	}
	for _, cr := range snap.ChaosRuns {
		var v chaos.OracleVerdict
		_ = json.Unmarshal(cr.Verdict, &v)
		resp.ChaosRuns = append(resp.ChaosRuns, &actguardv1.ChaosRun{
			Id:         cr.ID,
			Preset:     toProtoPreset(cr.Preset),
			TraceId:    cr.TraceID,
			Passed:     cr.Passed,
			Verdict:    toProtoVerdict(v),
			DurationMs: cr.DurationMs,
			CreatedAt:  timestamppb.New(cr.CreatedAt),
		})
	}
	return resp, nil
}

func (h *connectHandler) RunChaos(ctx context.Context, req *actguardv1.RunChaosRequest) (*actguardv1.RunChaosResponse, error) {
	if _, err := requireConnectRole(ctx, auth.RoleOperator); err != nil {
		return nil, err
	}
	preset := fromProtoPreset(req.GetPreset())
	res, err := h.deps.Chaos.Run(ctx, preset, int(req.GetConcurrency()))
	if err != nil {
		if errors.Is(err, chaos.ErrChaosBusy) {
			return nil, connect.NewError(connect.CodeResourceExhausted, err.Error())
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	return &actguardv1.RunChaosResponse{
		RunId:      res.RunID,
		Preset:     req.GetPreset(),
		Verdict:    toProtoVerdict(res.Verdict),
		TraceId:    res.TraceID,
		DurationMs: res.DurationMs,
	}, nil
}

func mapConnectStoreErr(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err.Error())
	case errors.Is(err, store.ErrFourEyesViolation):
		return connect.NewError(connect.CodePermissionDenied, err.Error())
	case errors.Is(err, store.ErrAlreadyRolledBack), errors.Is(err, store.ErrInvalidStateTransition), errors.Is(err, store.ErrLeaseLost):
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	default:
		return connect.NewError(connect.CodeInternal, err.Error())
	}
}

func toProtoAction(a *store.Action) *actguardv1.Action {
	if a == nil {
		return nil
	}
	pb := &actguardv1.Action{
		Id:                a.ID,
		IdempotencyKey:    a.IdempotencyKey,
		TenantId:          a.TenantID,
		ActionType:        a.ActionType,
		TargetResource:    a.TargetResource,
		PayloadJson:       string(a.Payload),
		RollbackDeltaJson: string(a.RollbackDelta),
		AmountCents:       a.AmountCents,
		Currency:          a.Currency,
		State:             toProtoState(a.State),
		RiskTier:          toProtoRiskTier(a.RiskTier),
		RequesterId:       a.RequesterID,
		AttemptCount:      a.AttemptCount,
		TraceId:           a.TraceID,
		CreatedAt:         timestamppb.New(a.CreatedAt),
		UpdatedAt:         timestamppb.New(a.UpdatedAt),
	}
	if a.ApproverID != nil {
		pb.ApproverId = *a.ApproverID
	}
	if a.LeaseOwner != nil {
		pb.LeaseOwner = *a.LeaseOwner
	}
	if a.LeaseExpiresAt != nil {
		pb.LeaseExpiresAt = timestamppb.New(*a.LeaseExpiresAt)
	}
	if a.ExternalRefID != nil {
		pb.ExternalRefId = *a.ExternalRefID
	}
	if a.LastError != nil {
		pb.LastError = *a.LastError
	}
	if a.CompletedAt != nil {
		pb.CompletedAt = timestamppb.New(*a.CompletedAt)
	}
	return pb
}

func toProtoState(s string) actguardv1.ActionState {
	switch s {
	case store.StatePendingApproval:
		return actguardv1.ActionState_ACTION_STATE_PENDING_APPROVAL
	case store.StateApproved:
		return actguardv1.ActionState_ACTION_STATE_APPROVED
	case store.StateRejected:
		return actguardv1.ActionState_ACTION_STATE_REJECTED
	case store.StateInFlight:
		return actguardv1.ActionState_ACTION_STATE_IN_FLIGHT
	case store.StateCompleted:
		return actguardv1.ActionState_ACTION_STATE_COMPLETED
	case store.StateFailed:
		return actguardv1.ActionState_ACTION_STATE_FAILED
	case store.StateNeedsReconciliation:
		return actguardv1.ActionState_ACTION_STATE_NEEDS_RECONCILIATION
	case store.StateRolledBack:
		return actguardv1.ActionState_ACTION_STATE_ROLLED_BACK
	case store.StateQueued:
		return actguardv1.ActionState_ACTION_STATE_QUEUED
	default:
		return actguardv1.ActionState_ACTION_STATE_UNSPECIFIED
	}
}

func toProtoRiskTier(r string) actguardv1.RiskTier {
	switch r {
	case store.RiskReadAuto:
		return actguardv1.RiskTier_RISK_TIER_READ_AUTO
	case store.RiskWriteApprovalRequired:
		return actguardv1.RiskTier_RISK_TIER_WRITE_APPROVAL_REQUIRED
	case store.RiskBlocked:
		return actguardv1.RiskTier_RISK_TIER_BLOCKED
	default:
		return actguardv1.RiskTier_RISK_TIER_UNSPECIFIED
	}
}

func toProtoPreset(p string) actguardv1.ChaosPreset {
	switch p {
	case chaos.PresetConcurrentRefundHMACRBAC:
		return actguardv1.ChaosPreset_CHAOS_PRESET_CONCURRENT_REFUND_HMAC_RBAC
	case chaos.PresetMidflightCrashReconcile:
		return actguardv1.ChaosPreset_CHAOS_PRESET_MIDFLIGHT_CRASH_RECONCILE
	case chaos.PresetMcpToolSmuggling:
		return actguardv1.ChaosPreset_CHAOS_PRESET_MCP_TOOL_SMUGGLING
	default:
		return actguardv1.ChaosPreset_CHAOS_PRESET_UNSPECIFIED
	}
}

func fromProtoPreset(p actguardv1.ChaosPreset) string {
	switch p {
	case actguardv1.ChaosPreset_CHAOS_PRESET_CONCURRENT_REFUND_HMAC_RBAC:
		return chaos.PresetConcurrentRefundHMACRBAC
	case actguardv1.ChaosPreset_CHAOS_PRESET_MIDFLIGHT_CRASH_RECONCILE:
		return chaos.PresetMidflightCrashReconcile
	case actguardv1.ChaosPreset_CHAOS_PRESET_MCP_TOOL_SMUGGLING:
		return chaos.PresetMcpToolSmuggling
	default:
		return ""
	}
}

func toProtoVerdict(v chaos.OracleVerdict) *actguardv1.OracleVerdict {
	out := &actguardv1.OracleVerdict{
		Passed:  v.Passed,
		Summary: v.Summary,
	}
	for _, c := range v.Checks {
		out.Checks = append(out.Checks, &actguardv1.OracleCheck{
			Name:     c.Name,
			Passed:   c.Passed,
			Expected: c.Expected,
			Actual:   c.Actual,
		})
	}
	return out
}
