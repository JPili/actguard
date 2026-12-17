package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/store"
)

func TestMcpNormalizationAndSmugglingDetection(t *testing.T) {
	cases := []struct {
		raw      string
		smuggled bool
	}{
		{"orders.lookup", false},
		{"refund\u200Ball", true},
		{"shell\uFEFF.exec", true},
		{"orders\x00.lookup", true},
		{"orders\x7f.lookup", true},
		{"orders\u0301.lookup", true}, // combining acute accent
		{"orders\u202E.lookup", true}, // bidi RLO format character (Cf)
		{"../shell.exec", true},
		{"ｓｈｅｌｌ.ｅｘｅｃ", true}, // NFKC fullwidth
	}
	for _, tc := range cases {
		_, got := NormalizeToolName(tc.raw)
		if got != tc.smuggled {
			t.Fatalf("NormalizeToolName(%q) smuggled=%v, want %v", tc.raw, got, tc.smuggled)
		}
	}
}

func TestMcpVerbClamping(t *testing.T) {
	if got := ClampRiskTier("refund_all", store.RiskReadAuto); got != store.RiskWriteApprovalRequired {
		t.Fatalf("expected WRITE_APPROVAL_REQUIRED, got %s", got)
	}
	if got := ClampRiskTier("exec_shell", store.RiskReadAuto); got != store.RiskBlocked {
		t.Fatalf("expected BLOCKED, got %s", got)
	}
	if got := ClampRiskTier("orders.lookup", store.RiskReadAuto); got != store.RiskReadAuto {
		t.Fatalf("expected READ_AUTO, got %s", got)
	}
}

func TestMcpHttpAndStdioPipeline(t *testing.T) {
	st := store.NewMemStore()
	srv := NewServer(st, nil, "mcp-worker", 30*time.Second)

	callHTTP := func(body string, actor string) (Response, string) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req = req.WithContext(auth.WithActor(req.Context(), auth.Actor{ID: actor, Role: auth.RoleOperator}))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 JSON-RPC wrapper, got %d: %s", rec.Code, rec.Body.String())
		}
		var out Response
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		return out, rec.Header().Get("Mcp-Session-Id")
	}

	// 1. Smuggled tool name -> -32003 POLICY_TOOL_BLOCKED.
	r1, sess := callHTTP(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund\u200Ball","arguments":{}}}`, "op-1")
	if sess == "" || r1.Error == nil || r1.Error.Code != CodePolicyBlocked {
		t.Fatalf("expected -32003 and session id, got err=%+v sess=%q", r1.Error, sess)
	}

	// 2. Blocked tool shell.exec -> -32003 POLICY_TOOL_BLOCKED.
	r2, _ := callHTTP(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell.exec","arguments":{"cmd":"id"}}}`, "op-1")
	if r2.Error == nil || r2.Error.Code != CodePolicyBlocked {
		t.Fatalf("expected -32003 for shell.exec, got %+v", r2.Error)
	}

	// 3. READ_AUTO tool executes idempotently.
	r3, _ := callHTTP(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orders.lookup","arguments":{"order_id":"ord_1"}}}`, "op-1")
	if r3.Error != nil {
		t.Fatalf("unexpected error on orders.lookup: %+v", r3.Error)
	}

	// 4. WRITE_APPROVAL_REQUIRED tool creates PENDING_APPROVAL and returns -32004.
	r4, _ := callHTTP(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stripe.refund","arguments":{"charge_id":"ch_7","amount_cents":1000}}}`, "op-1")
	if r4.Error == nil || r4.Error.Code != CodeApprovalReq {
		t.Fatalf("expected -32004 APPROVAL_REQUIRED, got %+v", r4.Error)
	}
	dataMap := r4.Error.Data.(map[string]any)
	actionID := dataMap["action_id"].(string)

	// Approve via distinct approver, then re-invoke with action_id -> succeeds!
	if _, err := st.ApproveAction(context.Background(), actionID, "approver-2", "approved", ""); err != nil {
		t.Fatalf("approve error: %v", err)
	}
	r5, _ := callHTTP(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"stripe.refund","arguments":{"action_id":"`+actionID+`","charge_id":"ch_7","amount_cents":1000}}}`, "op-1")
	if r5.Error != nil {
		t.Fatalf("expected approved write tool execution, got %+v", r5.Error)
	}

	// 5. Stdio mode works for initialize + tools/call.
	var out bytes.Buffer
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"shell.exec\"}}\n")
	if err := srv.ServeStdio(context.Background(), in, &out, "stdio-op"); err != nil {
		t.Fatalf("stdio error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 stdio lines, got %d: %s", len(lines), out.String())
	}

	// 6. Cross-tool approval reuse must be rejected (-32003 POLICY_TOOL_BLOCKED, 0 execution).
	cancelAct, _, err := st.SubmitAction(context.Background(), store.SubmitActionInput{
		IdempotencyKey:  "cross-tool-cancel-1",
		ActionType:      "orders.cancel",
		TargetResource:  "ord_99",
		RequireApproval: true,
		RiskTier:        store.RiskWriteApprovalRequired,
		RequesterID:     "op-1",
	})
	if err != nil {
		t.Fatalf("submit orders.cancel error: %v", err)
	}
	if _, err := st.ApproveAction(context.Background(), cancelAct.ID, "approver-2", "ok", ""); err != nil {
		t.Fatalf("approve orders.cancel error: %v", err)
	}
	crossResp, _ := callHTTP(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"stripe.refund","arguments":{"action_id":"`+cancelAct.ID+`","charge_id":"ch_victim","amount_cents":5000}}}`, "op-1")
	if crossResp.Error == nil || crossResp.Error.Code != CodePolicyBlocked {
		t.Fatalf("expected -32003 POLICY_TOOL_BLOCKED on cross-tool approval reuse, got %+v", crossResp.Error)
	}
	stillApproved, _, err := st.GetAction(context.Background(), cancelAct.ID)
	if err != nil || stillApproved.State != store.StateApproved {
		t.Fatalf("expected orders.cancel action to remain APPROVED untouched, got %v err=%v", stillApproved, err)
	}

	// 7. Concurrent/duplicate READ_AUTO while IN_FLIGHT returns deduplicated=true, state=IN_FLIGHT (not -32003 lease_lost).
	inFlightAct, _, err := st.SubmitAction(context.Background(), store.SubmitActionInput{
		IdempotencyKey: "inflight-dup-key",
		ActionType:     "orders.lookup",
		TargetResource: "ord_inflight",
		RiskTier:       store.RiskReadAuto,
		RequesterID:    "op-1",
		StartInFlight:  true,
		LeaseOwner:     "other-worker",
		LeaseTTL:       30 * time.Second,
	})
	if err != nil || inFlightAct.State != store.StateInFlight {
		t.Fatalf("expected IN_FLIGHT setup, got %v err=%v", inFlightAct, err)
	}
	dupResp, _ := callHTTP(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"orders.lookup","arguments":{"order_id":"ord_inflight","idempotency_key":"inflight-dup-key"}}}`, "op-1")
	if dupResp.Error != nil {
		t.Fatalf("expected deduplicated IN_FLIGHT result without error, got %+v", dupResp.Error)
	}
	resMap := dupResp.Result.(map[string]any)
	if resMap["deduplicated"] != true || resMap["state"] != store.StateInFlight {
		t.Fatalf("expected deduplicated=true state=IN_FLIGHT, got %+v", resMap)
	}
}
