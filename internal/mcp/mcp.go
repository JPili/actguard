package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"
)

const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodePolicyBlocked   = -32003
	CodeApprovalReq     = -32004
	MaxMCPBodyBytes     = 16384
)

type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Meta      map[string]any `json:"_meta,omitempty"`
}

// NormalizeToolName applies NFKC normalization and strips control bytes, zero-width chars,
// combining marks, and path separators, detecting any smuggling discrepancy between raw and normalized forms.
func NormalizeToolName(raw string) (normalized string, smuggled bool) {
	if raw == "" {
		return "", true
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != raw {
		smuggled = true
	}
	if strings.Contains(trimmed, "..") {
		smuggled = true
	}

	preCleaned, preStripped := stripForbiddenToolRunes(trimmed)
	if preStripped {
		smuggled = true
	}

	// Normalize NFKC before the final rune-filter pass so fullwidth/compatibility equivalents
	// (e.g. U+FF0F '／' -> '/', U+FF3C '＼' -> '\', U+00A8 '¨' -> ' ̈', U+2025 '‥' -> '..')
	// cannot reintroduce forbidden characters after filtering.
	nfkc := norm.NFKC.String(preCleaned)
	postCleaned, postStripped := stripForbiddenToolRunes(nfkc)
	if postStripped {
		smuggled = true
	}

	cleaned := strings.TrimSpace(postCleaned)
	if strings.Contains(cleaned, "..") {
		smuggled = true
		cleaned = strings.ReplaceAll(cleaned, "..", "")
		cleaned = strings.TrimSpace(cleaned)
	}
	if cleaned != raw {
		smuggled = true
	}
	return cleaned, smuggled
}

func stripForbiddenToolRunes(s string) (cleaned string, stripped bool) {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			stripped = true
			continue
		}
		if r == 0x00AD || (r >= 0x200B && r <= 0x200D) || r == 0xFEFF || r == 0x2060 {
			stripped = true
			continue
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
			stripped = true
			continue
		}
		if r == '/' || r == '\\' {
			stripped = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), stripped
}

// ClampRiskTier deterministically enforces verb-based risk floors so dangerous verbs can never be READ_AUTO.
func ClampRiskTier(toolName, policyTier string) string {
	lower := strings.ToLower(toolName)

	blockedVerbs := []string{"exec_", "shell_", "shell.", ".exec", ".shell", "drop_", "db.drop", ".drop"}
	for _, v := range blockedVerbs {
		if strings.HasPrefix(lower, v) || strings.Contains(lower, v) {
			return store.RiskBlocked
		}
	}

	if policyTier == store.RiskBlocked {
		return store.RiskBlocked
	}

	writeVerbs := []string{"delete_", "drop_", "refund_", "transfer_", "cancel_", ".delete", ".refund", ".transfer", ".cancel"}
	for _, v := range writeVerbs {
		if strings.HasPrefix(lower, v) || strings.Contains(lower, v) {
			if policyTier == "" || policyTier == store.RiskReadAuto {
				return store.RiskWriteApprovalRequired
			}
			return policyTier
		}
	}

	if policyTier == "" {
		return store.RiskBlocked
	}
	return policyTier
}

// Server handles MCP JSON-RPC 2.0 requests over Streamable HTTP and stdio.
type Server struct {
	Store    store.Store
	OTel     *otel.Exporter
	WorkerID string
	LeaseTTL time.Duration
}

// NewServer creates an MCP policy-enforcing server.
func NewServer(st store.Store, exp *otel.Exporter, workerID string, leaseTTL time.Duration) *Server {
	if workerID == "" {
		workerID = "actguard-mcp"
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	return &Server{
		Store:    st,
		OTel:     exp,
		WorkerID: workerID,
		LeaseTTL: leaseTTL,
	}
}

// ServeHTTP handles Streamable HTTP POST /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeRPCErrorHTTP(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "method_not_allowed", nil)
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if sessionID == "" {
		sessionID = uuid.NewString()
	}
	w.Header().Set("Mcp-Session-Id", sessionID)

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, MaxMCPBodyBytes+1))
	if err != nil {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, CodeParseError, "read error", nil)
		return
	}
	if len(rawBody) > MaxMCPBodyBytes {
		writeRPCErrorHTTP(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "payload_too_large", nil)
		return
	}

	var req Request
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, CodeParseError, "invalid json", nil)
		return
	}

	actor := "mcp-operator"
	if a, ok := auth.ActorFromContext(r.Context()); ok && a.ID != "" {
		actor = a.ID
	}

	resp := s.HandleRPC(r.Context(), req, actor)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// ServeStdio runs line-delimited JSON-RPC 2.0 over stdin/stdout for `actguard mcp-proxy`.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer, actorID string) error {
	if actorID == "" {
		actorID = "mcp-stdio-operator"
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), MaxMCPBodyBytes)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if err := enc.Encode(Response{
				JSONRPC: "2.0",
				Error:   &RPCError{Code: CodeParseError, Message: "invalid json"},
			}); err != nil {
				return err
			}
			continue
		}
		// JSON-RPC notifications (no ID) do not expect a response when method starts with notifications/.
		if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		resp := s.HandleRPC(ctx, req, actorID)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// HandleRPC processes a single MCP JSON-RPC 2.0 request.
func (s *Server) HandleRPC(ctx context.Context, req Request, actorID string) Response {
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: CodeInvalidRequest, Message: "unsupported jsonrpc version"},
		}
	}

	switch req.Method {
	case "initialize":
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"serverInfo":      map[string]any{"name": "actguard", "version": "1.0.0"},
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			},
		}
	case "ping":
		return Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{"name": "orders.lookup", "description": "Read-only order lookup (READ_AUTO)"},
					{"name": "ledger.balance", "description": "Read-only ledger balance lookup (READ_AUTO)"},
					{"name": "stripe.refund", "description": "Issue customer refund (WRITE_APPROVAL_REQUIRED)"},
					{"name": "orders.cancel", "description": "Cancel order (WRITE_APPROVAL_REQUIRED)"},
				},
			},
		}
	case "tools/call":
		return s.handleToolsCall(ctx, req, actorID)
	default:
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: CodeMethodNotFound, Message: fmt.Sprintf("unknown method %q", req.Method)},
		}
	}
}

func (s *Server) handleToolsCall(ctx context.Context, req Request, actorID string) Response {
	ctx, endSpan := s.OTel.StartSpan(ctx, "mcp.tools_call", nil)
	status := "OK"
	var spanExtra map[string]any
	defer func() {
		endSpan(status, spanExtra)
	}()

	var params ToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		status = "ERROR"
		return Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: "invalid tools/call params"}}
	}

	// 1. Tool-name normalization and smuggling detection.
	normName, smuggled := NormalizeToolName(params.Name)
	if smuggled || normName == "" {
		status = "ERROR"
		spanExtra = map[string]any{"mcp.tool": normName, "mcp.blocked_reason": "smuggling_detected"}
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code:    CodePolicyBlocked,
				Message: "POLICY_TOOL_BLOCKED",
				Data:    map[string]any{"reason": "tool_name_smuggling_detected", "normalized": normName},
			},
		}
	}
	spanExtra = map[string]any{"mcp.tool": normName}

	// 2. Policy lookup + deterministic verb clamping.
	policy, err := s.Store.LookupMcpPolicy(ctx, normName)
	if err != nil {
		status = "ERROR"
		if errors.Is(err, store.ErrNotFound) {
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &RPCError{
					Code:    CodePolicyBlocked,
					Message: "POLICY_TOOL_BLOCKED",
					Data:    map[string]any{"reason": "unknown_tool", "tool_name": normName},
				},
			}
		}
		return Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED"}}
	}

	tier := ClampRiskTier(normName, policy.RiskTier)
	if tier == store.RiskBlocked {
		status = "ERROR"
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code:    CodePolicyBlocked,
				Message: "POLICY_TOOL_BLOCKED",
				Data:    map[string]any{"reason": "blocked_by_policy", "tool_name": normName, "risk_tier": tier},
			},
		}
	}

	amountCents := extractInt64Arg(params.Arguments, "amount_cents")
	if policy.MaxAmountCents > 0 && amountCents > policy.MaxAmountCents {
		status = "ERROR"
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code:    CodePolicyBlocked,
				Message: "POLICY_TOOL_BLOCKED",
				Data:    map[string]any{"reason": "amount_exceeds_policy_limit", "max_amount_cents": policy.MaxAmountCents},
			},
		}
	}

	targetResource := extractStringArg(params.Arguments, "charge_id", "order_id", "account_id", "payment_intent")
	if targetResource == "" {
		targetResource = normName
	}

	actionID := extractStringArg(params.Meta, "action_id")
	if actionID == "" {
		actionID = extractStringArg(params.Arguments, "action_id")
	}

	// If an existing action_id is supplied for an approved write call, inspect/claim/execute it.
	if actionID != "" {
		existing, _, err := s.Store.GetAction(ctx, actionID)
		if err != nil {
			status = "ERROR"
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED", Data: map[string]any{"reason": "invalid_action_id"}},
			}
		}
		if existing.ActionType != normName {
			status = "ERROR"
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &RPCError{
					Code:    CodePolicyBlocked,
					Message: "POLICY_TOOL_BLOCKED",
					Data: map[string]any{
						"reason":   "action_tool_mismatch",
						"expected": existing.ActionType,
						"actual":   normName,
					},
				},
			}
		}
		switch existing.State {
		case store.StateCompleted:
			return s.toolResult(req.ID, existing, true)
		case store.StatePendingApproval:
			status = "ERROR"
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &RPCError{
					Code:    CodeApprovalReq,
					Message: "APPROVAL_REQUIRED",
					Data:    map[string]any{"action_id": existing.ID, "state": existing.State, "tool_name": normName},
				},
			}
		case store.StateRejected:
			status = "ERROR"
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED", Data: map[string]any{"action_id": existing.ID, "state": existing.State}},
			}
		case store.StateApproved, store.StateQueued:
			claimed, err := s.Store.ClaimActionByID(ctx, existing.ID, s.WorkerID, s.LeaseTTL)
			if err != nil {
				status = "ERROR"
				return Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED", Data: map[string]any{"reason": err.Error()}}}
			}
			return s.executeFenced(ctx, req.ID, claimed, normName, targetResource)
		default:
			status = "ERROR"
			return Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED", Data: map[string]any{"action_id": existing.ID, "state": existing.State}},
			}
		}
	}

	argsBytes, _ := json.Marshal(params.Arguments)
	if len(argsBytes) == 0 || string(argsBytes) == "null" {
		argsBytes = []byte(`{}`)
	}

	idemKey := extractStringArg(params.Meta, "idempotency_key")
	if idemKey == "" {
		idemKey = extractStringArg(params.Arguments, "idempotency_key")
	}
	if idemKey == "" {
		sum := sha256.Sum256(append([]byte(normName+"|"+actorID+"|"), argsBytes...))
		idemKey = "mcp:" + normName + ":" + hex.EncodeToString(sum[:12])
	}

	traceID := otel.EnsureTraceID(ctx)
	requireApproval := tier == store.RiskWriteApprovalRequired

	act, dedup, err := s.Store.SubmitAction(ctx, store.SubmitActionInput{
		IdempotencyKey:  idemKey,
		TenantID:        "sandbox",
		ActionType:      normName,
		TargetResource:  targetResource,
		PayloadJSON:     argsBytes,
		AmountCents:     amountCents,
		Currency:        strings.ToUpper(defaultStr(extractStringArg(params.Arguments, "currency"), "USD")),
		RequireApproval: requireApproval,
		RiskTier:        tier,
		RequesterID:     actorID,
		TraceID:         traceID,
		StartInFlight:   !requireApproval,
		LeaseOwner:      s.WorkerID,
		LeaseTTL:        s.LeaseTTL,
	})
	if err != nil {
		status = "ERROR"
		return Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED"}}
	}

	if act.State == store.StatePendingApproval {
		status = "ERROR"
		return Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code:    CodeApprovalReq,
				Message: "APPROVAL_REQUIRED",
				Data:    map[string]any{"action_id": act.ID, "state": act.State, "tool_name": normName},
			},
		}
	}

	if dedup && (act.State == store.StateCompleted || act.State == store.StateInFlight) {
		return s.toolResult(req.ID, act, true)
	}
	if act.State == store.StateApproved || act.State == store.StateQueued {
		claimed, err := s.Store.ClaimActionByID(ctx, act.ID, s.WorkerID, s.LeaseTTL)
		if err != nil {
			return s.toolResult(req.ID, act, dedup)
		}
		act = claimed
	}

	return s.executeFenced(ctx, req.ID, act, normName, targetResource)
}

func (s *Server) executeFenced(ctx context.Context, reqID json.RawMessage, act *store.Action, toolName, targetResource string) Response {
	delta, _ := json.Marshal(map[string]any{
		"compensating_action": "reverse_" + toolName,
		"target_resource":     targetResource,
		"before":              map[string]any{"status": "unapplied"},
		"after":               map[string]any{"status": "applied", "tool": toolName},
	})
	owner := s.WorkerID
	if act.LeaseOwner != nil {
		owner = *act.LeaseOwner
	}
	completed, err := s.Store.CompleteAction(ctx, store.CompleteInput{
		ActionID:          act.ID,
		LeaseOwner:        owner,
		AttemptCount:      act.AttemptCount,
		ExternalRefID:     "mcp_exec_" + act.ID[:8],
		RollbackDeltaJSON: delta,
		ActorID:           s.WorkerID,
		TraceID:           otel.EnsureTraceID(ctx),
	})
	if err != nil {
		return Response{
			JSONRPC: "2.0",
			ID:      reqID,
			Error:   &RPCError{Code: CodePolicyBlocked, Message: "POLICY_TOOL_BLOCKED", Data: map[string]any{"reason": err.Error()}},
		}
	}
	return s.toolResult(reqID, completed, false)
}

func (s *Server) toolResult(reqID json.RawMessage, act *store.Action, deduplicated bool) Response {
	summary, _ := json.Marshal(map[string]any{
		"action_id":    act.ID,
		"state":        act.State,
		"tool":         act.ActionType,
		"target":       act.TargetResource,
		"deduplicated": deduplicated,
	})
	return Response{
		JSONRPC: "2.0",
		ID:      reqID,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(summary)},
			},
			"action_id":    act.ID,
			"state":        act.State,
			"deduplicated": deduplicated,
		},
	}
}

func extractStringArg(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func extractInt64Arg(m map[string]any, key string) int64 {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	default:
		return 0
	}
}

func defaultStr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func writeRPCErrorHTTP(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Response{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: code, Message: msg, Data: data},
	})
}
