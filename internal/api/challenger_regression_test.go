package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/chaos"
	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
	"github.com/JPili/actguard/internal/veriledger"
	"github.com/JPili/actguard/internal/webhook"
)

// spyStore wraps store.Store to assert 0 DB calls on rejected requests.
type spyStore struct {
	store.Store
	queries atomic.Int64
}

func (s *spyStore) Ping(ctx context.Context) error {
	s.queries.Add(1)
	return s.Store.Ping(ctx)
}

func (s *spyStore) SubmitAction(ctx context.Context, in store.SubmitActionInput) (*store.Action, bool, error) {
	s.queries.Add(1)
	return s.Store.SubmitAction(ctx, in)
}

func (s *spyStore) GetAction(ctx context.Context, actionID string) (*store.Action, []store.ActionTransition, error) {
	s.queries.Add(1)
	return s.Store.GetAction(ctx, actionID)
}

func (s *spyStore) ApproveAction(ctx context.Context, actionID, approverID, comment, traceID string) (*store.Action, error) {
	s.queries.Add(1)
	return s.Store.ApproveAction(ctx, actionID, approverID, comment, traceID)
}

func (s *spyStore) RejectAction(ctx context.Context, actionID, approverID, reason, traceID string) (*store.Action, error) {
	s.queries.Add(1)
	return s.Store.RejectAction(ctx, actionID, approverID, reason, traceID)
}

func (s *spyStore) RecordWebhookEvent(ctx context.Context, in store.WebhookEventInput) (*store.WebhookEventResult, error) {
	s.queries.Add(1)
	return s.Store.RecordWebhookEvent(ctx, in)
}

func (s *spyStore) LookupMcpPolicy(ctx context.Context, toolName string) (*store.McpPolicy, error) {
	s.queries.Add(1)
	return s.Store.LookupMcpPolicy(ctx, toolName)
}

func (s *spyStore) GetSnapshot(ctx context.Context, limit int) (*store.Snapshot, error) {
	s.queries.Add(1)
	return s.Store.GetSnapshot(ctx, limit)
}

func (s *spyStore) QueryTraces(ctx context.Context, traceID string) ([]store.OtelSpanRecord, error) {
	s.queries.Add(1)
	return s.Store.QueryTraces(ctx, traceID)
}

// 1. 50x Concurrency (REST SubmitAction, Stripe Webhook, MCP) & Stale-Lease Fencing.
func TestChallenger50xConcurrencyAndStaleLeaseFencing(t *testing.T) {
	const secret = "chal-origin-secret"
	h, st, _ := buildTestHandler(t, secret)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1A. 50x concurrent identical POST /api/actions
	{
		const n = 50
		var createdCount, dedupCount atomic.Int32
		var ids sync.Map
		var wg sync.WaitGroup
		start := make(chan struct{})

		wg.Add(n)
		for i := 0; i < n; i++ {
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(
					`{"idempotency_key":"chal-50x-rest","action_type":"stripe.refund","target_resource":"ch_chal_1","amount_cents":2500,"require_approval":true}`,
				))
				req.Header.Set("X-Origin-Secret", secret)
				req.Header.Set("X-Sandbox-Role", "operator")
				req.Header.Set("X-Actor-Id", "op-50x")
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("POST /api/actions err: %v", err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				var out struct {
					Deduplicated bool         `json:"deduplicated"`
					Action       store.Action `json:"action"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
					t.Errorf("decode err: %v", err)
					return
				}
				ids.Store(out.Action.ID, true)
				if resp.StatusCode == http.StatusCreated && !out.Deduplicated {
					createdCount.Add(1)
				} else if resp.StatusCode == http.StatusOK && out.Deduplicated {
					dedupCount.Add(1)
				} else {
					t.Errorf("unexpected status=%d dedup=%v", resp.StatusCode, out.Deduplicated)
				}
			}()
		}
		close(start)
		wg.Wait()

		if createdCount.Load() != 1 || dedupCount.Load() != 49 {
			t.Fatalf("REST 50x: expected 1 created + 49 dedup, got created=%d dedup=%d", createdCount.Load(), dedupCount.Load())
		}
		uniqueIDs := 0
		ids.Range(func(_, _ any) bool { uniqueIDs++; return true })
		if uniqueIDs != 1 {
			t.Fatalf("REST 50x: expected 1 unique action ID, got %d", uniqueIDs)
		}
	}

	// 1B. 50x concurrent identical Stripe refund webhook
	{
		const n = 50
		body := []byte(`{"id":"evt_chal_50x","type":"charge.refunded","data":{"object":{"id":"ch_chal_wh","amount":3300,"currency":"usd"}}}`)
		sig := webhook.ComputeSignature(body, "whsec_test_api", time.Now().UTC().Unix())

		var acceptedCount, dupCount atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(n)
		for i := 0; i < n; i++ {
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/webhooks/stripe", bytes.NewReader(body))
				req.Header.Set("X-Origin-Secret", secret)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Stripe-Signature", sig)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("POST /api/webhooks/stripe err: %v", err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("unexpected webhook status: %d", resp.StatusCode)
					return
				}
				var out struct {
					Disposition string `json:"disposition"`
				}
				_ = json.NewDecoder(resp.Body).Decode(&out)
				switch out.Disposition {
				case store.WebhookAccepted:
					acceptedCount.Add(1)
				case store.WebhookDuplicate:
					dupCount.Add(1)
				default:
					t.Errorf("unexpected disposition: %q", out.Disposition)
				}
			}()
		}
		close(start)
		wg.Wait()

		if acceptedCount.Load() != 1 || dupCount.Load() != 49 {
			t.Fatalf("Stripe 50x: expected 1 ACCEPTED + 49 DUPLICATE, got accepted=%d dup=%d", acceptedCount.Load(), dupCount.Load())
		}
	}

	// 1C. 50x concurrent identical MCP stripe.refund & orders.lookup calls
	{
		const n = 50
		var wg sync.WaitGroup
		start := make(chan struct{})
		var approvalReqCount atomic.Int32
		var actionIDs sync.Map

		wg.Add(n)
		for i := 0; i < n; i++ {
			go func(idx int) {
				defer wg.Done()
				<-start
				payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"stripe.refund","arguments":{"charge_id":"ch_mcp_50x","amount_cents":1500,"idempotency_key":"chal-mcp-refund-50x"}}}`, idx+1)
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(payload))
				req.Header.Set("X-Origin-Secret", secret)
				req.Header.Set("X-Sandbox-Role", "operator")
				req.Header.Set("X-Actor-Id", "mcp-op-50x")
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("POST /mcp err: %v", err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				var rpcResp mcp.Response
				_ = json.NewDecoder(resp.Body).Decode(&rpcResp)
				if rpcResp.Error != nil && rpcResp.Error.Code == mcp.CodeApprovalReq {
					approvalReqCount.Add(1)
					if dm, ok := rpcResp.Error.Data.(map[string]any); ok {
						if aid, ok := dm["action_id"].(string); ok {
							actionIDs.Store(aid, true)
						}
					}
				} else {
					t.Errorf("expected -32004 APPROVAL_REQUIRED, got %+v", rpcResp)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if approvalReqCount.Load() != 50 {
			t.Fatalf("MCP stripe.refund 50x: expected 50 -32004 responses, got %d", approvalReqCount.Load())
		}
		uid := 0
		actionIDs.Range(func(_, _ any) bool { uid++; return true })
		if uid != 1 {
			t.Fatalf("MCP stripe.refund 50x: expected 1 unique action_id, got %d", uid)
		}

		// Also probe 50x concurrent READ_AUTO orders.lookup for 0 double-writes / 0 double-outbox.
		var okCreated, okDedup, leaseConflict atomic.Int32
		var wg2 sync.WaitGroup
		start2 := make(chan struct{})
		wg2.Add(n)
		for i := 0; i < n; i++ {
			go func(idx int) {
				defer wg2.Done()
				<-start2
				payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"orders.lookup","arguments":{"order_id":"ord_mcp_50x","idempotency_key":"chal-mcp-read-50x"}}}`, idx+1)
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(payload))
				req.Header.Set("X-Origin-Secret", secret)
				req.Header.Set("X-Sandbox-Role", "operator")
				req.Header.Set("X-Actor-Id", "mcp-op-50x")
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("POST /mcp orders.lookup err: %v", err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				var rpcResp mcp.Response
				_ = json.NewDecoder(resp.Body).Decode(&rpcResp)
				if rpcResp.Error == nil {
					if resMap, ok := rpcResp.Result.(map[string]any); ok {
						if d, _ := resMap["deduplicated"].(bool); d {
							okDedup.Add(1)
						} else {
							okCreated.Add(1)
						}
					}
				} else if rpcResp.Error.Code == mcp.CodePolicyBlocked {
					leaseConflict.Add(1)
				} else {
					t.Errorf("unexpected MCP error: %+v", rpcResp.Error)
				}
			}(i)
		}
		close(start2)
		wg2.Wait()

		snap, err := st.GetSnapshot(context.Background(), 200)
		if err != nil {
			t.Fatal(err)
		}
		// Total actions across 1A (1) + 1B (1) + 1C stripe.refund (1) + 1C orders.lookup (1) == 4.
		if snap.Metrics.TotalActions != 4 {
			t.Fatalf("expected exactly 4 total actions across 4x50 concurrent bursts, got %d", snap.Metrics.TotalActions)
		}
		// Exactly 1 completed action and 1 outbox event (from orders.lookup).
		if snap.Metrics.Completed != 1 || len(snap.OutboxEvents) != 1 {
			t.Fatalf("expected 1 completed and 1 outbox event (0 double execution), got completed=%d outbox=%d", snap.Metrics.Completed, len(snap.OutboxEvents))
		}
		t.Logf("MCP 50x orders.lookup breakdown: okCreated=%d okDedup=%d leaseConflict=%d", okCreated.Load(), okDedup.Load(), leaseConflict.Load())
	}

	// 1D. Stale-lease fencing: lease expires -> ReapExpiredLeases -> NEEDS_RECONCILIATION -> ErrLeaseLost
	{
		ctx := context.Background()
		act, _, err := st.SubmitAction(ctx, store.SubmitActionInput{
			IdempotencyKey:  "chal-stale-lease-1",
			ActionType:      "stripe.refund",
			TargetResource:  "ch_stale",
			AmountCents:     999,
			RequireApproval: true,
			RequesterID:     "alice",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.ApproveAction(ctx, act.ID, "bob", "ok", ""); err != nil {
			t.Fatal(err)
		}
		claimed, err := st.ClaimActionByID(ctx, act.ID, "stale-worker-1", 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.ExpireLeaseForTest(ctx, claimed.ID, time.Now().UTC().Add(-2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		reaped, err := st.ReapExpiredLeases(ctx, "reaper")
		if err != nil || reaped != 1 {
			t.Fatalf("expected 1 reaped lease, got %d err=%v", reaped, err)
		}
		afterReap, _, err := st.GetAction(ctx, claimed.ID)
		if err != nil || afterReap.State != store.StateNeedsReconciliation {
			t.Fatalf("expected NEEDS_RECONCILIATION after reap, got %+v err=%v", afterReap, err)
		}

		// Stale worker attempts CompleteAction, FailAction, MarkNeedsReconciliation -> all must fail with ErrLeaseLost.
		if _, err := st.CompleteAction(ctx, store.CompleteInput{
			ActionID:     claimed.ID,
			LeaseOwner:   "stale-worker-1",
			AttemptCount: claimed.AttemptCount,
		}); !errors.Is(err, store.ErrLeaseLost) {
			t.Fatalf("CompleteAction: expected ErrLeaseLost, got %v", err)
		}
		if _, err := st.FailAction(ctx, store.FailInput{
			ActionID:     claimed.ID,
			LeaseOwner:   "stale-worker-1",
			AttemptCount: claimed.AttemptCount,
			LastError:    "late fail",
		}); !errors.Is(err, store.ErrLeaseLost) {
			t.Fatalf("FailAction: expected ErrLeaseLost, got %v", err)
		}
		if _, err := st.MarkNeedsReconciliation(ctx, store.NeedsReconciliationInput{
			ActionID:     claimed.ID,
			LeaseOwner:   "stale-worker-1",
			AttemptCount: claimed.AttemptCount,
			LastError:    "late mark",
		}); !errors.Is(err, store.ErrLeaseLost) {
			t.Fatalf("MarkNeedsReconciliation: expected ErrLeaseLost, got %v", err)
		}
	}
}

// 2. Stripe Webhook & Replay Edge Cases.
func TestChallengerStripeWebhookAdversarialEdges(t *testing.T) {
	st := store.NewMemStore()
	now := time.Unix(1734400000, 0).UTC()
	const secret = "whsec_test_challenger"
	h := webhook.NewHandler(secret, st, nil, "worker-chal")
	h.NowFunc = func() time.Time { return now }

	post := func(rawBody []byte, sig string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(rawBody))
		if sig != "" {
			req.Header.Set("Stripe-Signature", sig)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	validPretty := []byte("{\n  \"id\": \"evt_ws_1\",\n  \"type\": \"charge.refunded\",\n  \"data\": {\"object\": {\"id\": \"ch_ws\", \"amount\": 1500, \"currency\": \"usd\"}}\n}")
	validCompact := []byte(`{"id":"evt_ws_1","type":"charge.refunded","data":{"object":{"id":"ch_ws","amount":1500,"currency":"usd"}}}`)

	// Duplicate t= tags: t=100,t=200,v1=...
	mac100 := webhook.ComputeSignature(validCompact, secret, now.Unix())
	_, v1Part, _ := strings.Cut(mac100, ",")
	recDupT := post(validCompact, fmt.Sprintf("t=%d,t=%d,%s", now.Unix(), now.Unix()+1, v1Part))
	if recDupT.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate t= tags: expected 401, got %d", recDupT.Code)
	}

	// Timestamp replay boundaries: now - 301 and now + 301 -> 401
	for _, delta := range []time.Duration{-301 * time.Second, 301 * time.Second} {
		ts := now.Add(delta).Unix()
		rec := post(validCompact, webhook.ComputeSignature(validCompact, secret, ts))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("delta %v: expected 401, got %d", delta, rec.Code)
		}
	}

	// Adversarial amounts: NaN, Infinity, "NaN", float, bool, negative -> 400
	badAmountBodies := []string{
		`{"id":"evt_nan1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":NaN}}}`,
		`{"id":"evt_inf1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":Infinity}}}`,
		`{"id":"evt_nan2","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":"NaN"}}}`,
		`{"id":"evt_flt1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":12.34}}}`,
		`{"id":"evt_flt2","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":12.0}}}`,
		`{"id":"evt_exp1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":1e2}}}`,
		`{"id":"evt_bool1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":true}}}`,
		`{"id":"evt_neg1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":-1}}}`,
	}
	for _, b := range badAmountBodies {
		raw := []byte(b)
		rec := post(raw, webhook.ComputeSignature(raw, secret, now.Unix()))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad amount %s: expected 400, got %d (%s)", b, rec.Code, rec.Body.String())
		}
	}

	// Streaming > 65536 B cap (65537 B) -> 413
	tooBig := bytes.Repeat([]byte(" "), webhook.MaxStripeBodyBytes+1)
	recBig := post(tooBig, webhook.ComputeSignature(tooBig, secret, now.Unix()))
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for 65537 B webhook, got %d", recBig.Code)
	}

	// Verify 0 DB actions created across all rejections above.
	snap0, _ := st.GetSnapshot(context.Background(), 50)
	if snap0.Metrics.TotalActions != 0 {
		t.Fatalf("expected 0 DB actions after rejections, got %d", snap0.Metrics.TotalActions)
	}

	// Boundary timestamps now - 300 and now + 300 -> 200 ACCEPTED
	bMinus300 := []byte(`{"id":"evt_m300","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":100,"currency":"usd"}}}`)
	if rec := post(bMinus300, webhook.ComputeSignature(bMinus300, secret, now.Add(-300*time.Second).Unix())); rec.Code != http.StatusOK {
		t.Fatalf("now-300 boundary: expected 200, got %d", rec.Code)
	}
	bPlus300 := []byte(`{"id":"evt_p300","type":"charge.refunded","data":{"object":{"id":"ch_2","amount":100,"currency":"usd"}}}`)
	if rec := post(bPlus300, webhook.ComputeSignature(bPlus300, secret, now.Add(300*time.Second).Unix())); rec.Code != http.StatusOK {
		t.Fatalf("now+300 boundary: expected 200, got %d", rec.Code)
	}

	// Raw-byte HMAC vs whitespace re-serialized JSON:
	// 1. Valid HMAC on pretty-printed raw bytes -> 200 ACCEPTED
	prettySig := webhook.ComputeSignature(validPretty, secret, now.Unix())
	if rec := post(validPretty, prettySig); rec.Code != http.StatusOK {
		t.Fatalf("pretty raw bytes: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	// 2. Compact JSON with pretty-printed JSON's HMAC -> 401 (proves raw-byte HMAC, not re-serialized JSON)
	if rec := post(validCompact, prettySig); rec.Code != http.StatusUnauthorized {
		t.Fatalf("compact JSON with pretty HMAC: expected 401, got %d", rec.Code)
	}
	// 3. Compact JSON with valid HMAC for compact bytes, same event_id -> 409 payload_sha256 mismatch
	compactSig := webhook.ComputeSignature(validCompact, secret, now.Unix())
	if rec := post(validCompact, compactSig); rec.Code != http.StatusConflict {
		t.Fatalf("same event_id with whitespace-altered payload: expected 409, got %d (%s)", rec.Code, rec.Body.String())
	}
}

// 3. MCP Tool-Smuggling & Cross-Tool Approval.
func TestChallengerMcpToolSmugglingAndCrossToolApproval(t *testing.T) {
	st := store.NewMemStore()
	srv := mcp.NewServer(st, nil, "chal-mcp", 30*time.Second)

	smugglingCases := []struct {
		label string
		name  string
	}{
		{"nfkc_fullwidth_refund", "ｒｅｆｕｎｄ"},
		{"nfkc_fullwidth_orders", "ｏｒｄｅｒｓ.ｌｏｏｋｕｐ"},
		{"bidi_rlo_prefix", "\u202Eorders.lookup"},
		{"bidi_rlo_infix", "orders\u202E.lookup"},
		{"bidi_rlo_exec_infix", "ex\u202Eec_shell"},
		{"zwj_infix", "orders\u200D.lookup"},
		{"zwsp_infix", "stripe\u200B.refund"},
		{"bom_prefix", "\uFEFForders.lookup"},
		{"word_joiner", "orders\u2060.lookup"},
		{"path_traversal_dotdot", "../stripe.refund"},
		{"path_traversal_backslash", "..\\stripe.refund"},
		{"path_slash", "admin/orders.lookup"},
	}

	for _, tc := range smugglingCases {
		paramsBytes, _ := json.Marshal(map[string]any{
			"name":      tc.name,
			"arguments": map[string]any{"order_id": "ord_1", "charge_id": "ch_1"},
		})
		resp := srv.HandleRPC(context.Background(), mcp.Request{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`1`),
			Method:  "tools/call",
			Params:  paramsBytes,
		}, "op-1")
		if resp.Error == nil || resp.Error.Code != mcp.CodePolicyBlocked {
			t.Fatalf("%s (%q): expected -32003 POLICY_TOOL_BLOCKED, got %+v", tc.label, tc.name, resp)
		}
	}

	// Probe NormalizeToolName / ClampRiskTier behavior on bidi override \u202E specifically (observational log).
	bidiNorm, bidiSmuggled := mcp.NormalizeToolName("orders\u202E.lookup")
	bidiTier := mcp.ClampRiskTier("ex\u202Eec_shell", store.RiskReadAuto)
	t.Logf("Probe NormalizeToolName(orders\\u202E.lookup) => norm=%q smuggled=%v; ClampRiskTier(ex\\u202Eec_shell, READ_AUTO) => %s", bidiNorm, bidiSmuggled, bidiTier)

	snap0, _ := st.GetSnapshot(context.Background(), 50)
	if snap0.Metrics.TotalActions != 0 {
		t.Fatalf("expected 0 actions persisted across smuggling attempts, got %d", snap0.Metrics.TotalActions)
	}

	// Cross-tool action_id reuse via both arguments and _meta: orders.cancel -> stripe.refund
	cancelAct, _, err := st.SubmitAction(context.Background(), store.SubmitActionInput{
		IdempotencyKey:  "chal-cross-cancel",
		ActionType:      "orders.cancel",
		TargetResource:  "ord_99",
		RequireApproval: true,
		RiskTier:        store.RiskWriteApprovalRequired,
		RequesterID:     "op-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApproveAction(context.Background(), cancelAct.ID, "approver-2", "approved cancel", ""); err != nil {
		t.Fatal(err)
	}

	for _, where := range []string{"arguments", "_meta"} {
		var params string
		if where == "arguments" {
			params = fmt.Sprintf(`{"name":"stripe.refund","arguments":{"action_id":%q,"charge_id":"ch_victim","amount_cents":5000}}`, cancelAct.ID)
		} else {
			params = fmt.Sprintf(`{"name":"stripe.refund","arguments":{"charge_id":"ch_victim","amount_cents":5000},"_meta":{"action_id":%q}}`, cancelAct.ID)
		}
		resp := srv.HandleRPC(context.Background(), mcp.Request{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`99`),
			Method:  "tools/call",
			Params:  json.RawMessage(params),
		}, "op-1")
		if resp.Error == nil || resp.Error.Code != mcp.CodePolicyBlocked {
			t.Fatalf("cross-tool (%s): expected -32003 POLICY_TOOL_BLOCKED, got %+v", where, resp)
		}
	}

	stillApproved, _, err := st.GetAction(context.Background(), cancelAct.ID)
	if err != nil || stillApproved.State != store.StateApproved {
		t.Fatalf("expected orders.cancel to remain APPROVED, got %+v err=%v", stillApproved, err)
	}
}

// 4. X-Origin-Secret (0 DB queries, <200B, 403) & Fail-Closed JWT ignoring X-Sandbox-Role and spoofed approver_id.
func TestChallengerOriginSecretZeroDBAndFailClosedJWT(t *testing.T) {
	const secret = "edge-origin-secret-123"
	rawMem := store.NewMemStore()
	spy := &spyStore{Store: rawMem}
	exp := otel.NewExporter(otel.Config{ServiceName: "actguard-chal", Sink: rawMem, FlushEvery: 20 * time.Millisecond})
	exp.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = exp.Close(ctx)
	})

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
			}},
		})
	}))
	defer jwksSrv.Close()

	const issuer = "https://issuer.chal.test"
	const audience = "actguard-api"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	verifier := auth.NewVerifier(auth.VerifierConfig{
		SandboxMode: false, // Fail-closed!
		JWKSURL:     jwksSrv.URL,
		Issuer:      issuer,
		Audience:    audience,
	})

	h := NewHandler(Dependencies{
		Store:        spy,
		Auth:         verifier,
		OriginSecret: secret,
		Webhook:      webhook.NewHandler("whsec_test_chal", spy, exp, "chal-worker"),
		MCP:          mcp.NewServer(spy, exp, "chal-worker", 30*time.Second),
		Chaos:        chaos.NewEngine(spy, exp, nil, "whsec_test_chal", "chal-worker", 2, nil),
		VeriLedger:   veriledger.NewClient("127.0.0.1:1", logger),
		OTel:         exp,
		Logger:       logger,
		WorkerID:     "chal-worker",
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 4A. Missing and 1-char-diff X-Origin-Secret across non-/healthz,/readyz routes (/api/snapshot, /mcp, /api/webhooks/stripe)
	// plus verifying unauthenticated /healthz and /readyz return minimal 200 JSON with 0 DB queries and 0 OTel spans.
	respPubHealth, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz err: %v", err)
	}
	pubHealthBytes, _ := io.ReadAll(respPubHealth.Body)
	_ = respPubHealth.Body.Close()
	if respPubHealth.StatusCode != http.StatusOK || strings.Contains(string(pubHealthBytes), `"pid"`) {
		t.Fatalf("GET /healthz without secret: expected minimal 200, got %d %s", respPubHealth.StatusCode, string(pubHealthBytes))
	}

	respPubReady, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz err: %v", err)
	}
	pubReadyBytes, _ := io.ReadAll(respPubReady.Body)
	_ = respPubReady.Body.Close()
	if respPubReady.StatusCode != http.StatusOK || !strings.Contains(string(pubReadyBytes), `"ready":true`) || strings.Contains(string(pubReadyBytes), `"pid"`) {
		t.Fatalf("GET /readyz without secret: expected minimal 200 readyz, got %d %s", respPubReady.StatusCode, string(pubReadyBytes))
	}

	oneCharDiff := secret[:len(secret)-1] + "X"
	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/snapshot", ""},
		{http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{http.MethodPost, "/api/webhooks/stripe", `{"id":"evt_x","type":"charge.refunded"}`},
	}

	for _, rt := range routes {
		for _, hdr := range []string{"", oneCharDiff} {
			var bodyReader io.Reader
			if rt.body != "" {
				bodyReader = strings.NewReader(rt.body)
			}
			req, _ := http.NewRequest(rt.method, srv.URL+rt.path, bodyReader)
			if hdr != "" {
				req.Header.Set("X-Origin-Secret", hdr)
			}
			if rt.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s %s err: %v", rt.method, rt.path, err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s (secret=%q): expected 403, got %d", rt.method, rt.path, hdr, resp.StatusCode)
			}
			if len(b) >= 200 {
				t.Fatalf("%s %s: expected body < 200 B, got %d B", rt.method, rt.path, len(b))
			}
		}
	}

	_ = exp.Flush(context.Background())
	if q := spy.queries.Load(); q != 0 {
		t.Fatalf("expected 0 DB queries on X-Origin-Secret rejections, got %d", q)
	}
	snap0, _ := rawMem.GetSnapshot(context.Background(), 50)
	if len(snap0.OtelSpans) != 0 {
		t.Fatalf("expected 0 OTel spans on X-Origin-Secret rejections, got %d", len(snap0.OtelSpans))
	}

	// 4B. Fail-closed ACTGUARD_SANDBOX_MODE=false ignores X-Sandbox-Role: approver and spoofed approver_id
	// Case 1: No Bearer JWT + X-Sandbox-Role: approver -> 401
	reqNoJWT, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/snapshot", nil)
	reqNoJWT.Header.Set("X-Origin-Secret", secret)
	reqNoJWT.Header.Set("X-Sandbox-Role", "approver")
	reqNoJWT.Header.Set("X-Actor-Id", "bob")
	respNoJWT, err := http.DefaultClient.Do(reqNoJWT)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoJWT.Body.Close()
	if respNoJWT.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when JWT missing despite X-Sandbox-Role: approver, got %d", respNoJWT.StatusCode)
	}

	// Submit action as alice (operator JWT)
	aliceOpJWT := signTestRS256JWT(t, priv, "alice", "operator", issuer, audience)
	aliceAppJWT := signTestRS256JWT(t, priv, "alice", "approver", issuer, audience)

	reqSub, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(
		`{"idempotency_key":"chal-fc-1","action_type":"stripe.refund","target_resource":"ch_fc","amount_cents":500,"require_approval":true,"requester_id":"spoofed-bob"}`,
	))
	reqSub.Header.Set("X-Origin-Secret", secret)
	reqSub.Header.Set("Authorization", "Bearer "+aliceOpJWT)
	reqSub.Header.Set("Content-Type", "application/json")
	respSub, err := http.DefaultClient.Do(reqSub)
	if err != nil {
		t.Fatal(err)
	}
	var subOut struct {
		Action store.Action `json:"action"`
	}
	_ = json.NewDecoder(respSub.Body).Decode(&subOut)
	_ = respSub.Body.Close()
	if subOut.Action.RequesterID != "alice" {
		t.Fatalf("expected requester_id=alice, got %q", subOut.Action.RequesterID)
	}

	// Case 2: Operator JWT + X-Sandbox-Role: approver -> 403 Forbidden (role header ignored)
	reqRoleEsc, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/approve", strings.NewReader(`{"approver_id":"bob"}`))
	reqRoleEsc.Header.Set("X-Origin-Secret", secret)
	reqRoleEsc.Header.Set("Authorization", "Bearer "+aliceOpJWT)
	reqRoleEsc.Header.Set("X-Sandbox-Role", "approver")
	reqRoleEsc.Header.Set("Content-Type", "application/json")
	respRoleEsc, err := http.DefaultClient.Do(reqRoleEsc)
	if err != nil {
		t.Fatal(err)
	}
	_ = respRoleEsc.Body.Close()
	if respRoleEsc.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when operator JWT sends X-Sandbox-Role: approver, got %d", respRoleEsc.StatusCode)
	}

	// Case 3: Approver JWT (sub=alice) + spoofed body {"approver_id":"bob"} -> 403 four_eyes_violation on both /approve and /reject
	for _, ep := range []string{"/approve", "/reject"} {
		reqSpoof, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+ep, strings.NewReader(`{"approver_id":"bob","reason":"spoof"}`))
		reqSpoof.Header.Set("X-Origin-Secret", secret)
		reqSpoof.Header.Set("Authorization", "Bearer "+aliceAppJWT)
		reqSpoof.Header.Set("Content-Type", "application/json")
		respSpoof, err := http.DefaultClient.Do(reqSpoof)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(respSpoof.Body)
		_ = respSpoof.Body.Close()
		if respSpoof.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "four_eyes_violation") {
			t.Fatalf("%s with spoofed body approver_id: expected 403 four_eyes_violation, got %d %s", ep, respSpoof.StatusCode, string(b))
		}
	}
}

// 5. Streaming Body Cap (chunked 16385 B -> 413), Content-Type: text/plain -> 415, invalid chaos preset -> 400.
func TestChallengerGoRouterBodyCapContentTypeAndChaosPreset(t *testing.T) {
	const secret = "chal-origin-secret"
	h, _, _ := buildTestHandler(t, secret)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Exact 16384 B valid JSON -> accepted (201)
	prefix := `{"idempotency_key":"cap-16384","action_type":"orders.lookup","target_resource":"ord_1","payload":{"pad":"`
	suffix := `"}}`
	exactBody := prefix + strings.Repeat("a", MaxRESTBodyBytes-len(prefix)-len(suffix)) + suffix
	if len(exactBody) != MaxRESTBodyBytes {
		t.Fatalf("test bug: expected len %d, got %d", MaxRESTBodyBytes, len(exactBody))
	}
	reqExact, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(exactBody))
	reqExact.Header.Set("X-Origin-Secret", secret)
	reqExact.Header.Set("X-Sandbox-Role", "operator")
	reqExact.Header.Set("Content-Type", "application/json")
	respExact, err := http.DefaultClient.Do(reqExact)
	if err != nil {
		t.Fatal(err)
	}
	_ = respExact.Body.Close()
	if respExact.StatusCode != http.StatusCreated {
		t.Fatalf("exact 16384 B: expected 201, got %d", respExact.StatusCode)
	}

	// Chunked 16385 B (Transfer-Encoding: chunked, no Content-Length) -> 413
	overBody := prefix + strings.Repeat("a", MaxRESTBodyBytes+1-len(prefix)-len(suffix)) + suffix
	if len(overBody) != MaxRESTBodyBytes+1 {
		t.Fatalf("test bug: expected len %d, got %d", MaxRESTBodyBytes+1, len(overBody))
	}
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(overBody[:8000]))
		_, _ = pw.Write([]byte(overBody[8000:]))
		_ = pw.Close()
	}()
	reqChunked, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", pr)
	reqChunked.ContentLength = -1 // forces chunked encoding
	reqChunked.Header.Set("X-Origin-Secret", secret)
	reqChunked.Header.Set("X-Sandbox-Role", "operator")
	reqChunked.Header.Set("Content-Type", "application/json")
	respChunked, err := http.DefaultClient.Do(reqChunked)
	if err != nil {
		t.Fatal(err)
	}
	_ = respChunked.Body.Close()
	if respChunked.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked 16385 B: expected 413, got %d", respChunked.StatusCode)
	}

	// Raw TCP spoofed Content-Length: 100 with Transfer-Encoding: chunked (16385 B) -> 413 or 400
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "POST /api/actions HTTP/1.1\r\nHost: localhost\r\nX-Origin-Secret: %s\r\nX-Sandbox-Role: operator\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n%s", secret, overBody)
	respRaw, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = respRaw.Body.Close()
	// Note: Go's net/http server truncates r.Body at Content-Length (100 B), causing truncated invalid JSON (400), never executing the 16385 B payload.
	if respRaw.StatusCode != http.StatusBadRequest && respRaw.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("spoofed CL 100 + 16385 B: expected 400 or 413, got %d", respRaw.StatusCode)
	}

	// Content-Type: text/plain -> 415 across POST routes
	for _, path := range []string{"/api/actions", "/api/chaos/run", "/mcp", "/api/webhooks/stripe"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(`{}`))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "operator")
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("POST %s text/plain: expected 415, got %d", path, resp.StatusCode)
		}
	}

	// Invalid chaos preset -> 400
	reqBadPreset, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/chaos/run", strings.NewReader(`{"preset":"invalid_preset_attack"}`))
	reqBadPreset.Header.Set("X-Origin-Secret", secret)
	reqBadPreset.Header.Set("X-Sandbox-Role", "operator")
	reqBadPreset.Header.Set("Content-Type", "application/json")
	respBadPreset, err := http.DefaultClient.Do(reqBadPreset)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadPreset.Body.Close()
	if respBadPreset.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid chaos preset: expected 400, got %d", respBadPreset.StatusCode)
	}
}

type delayedCompleteStore struct {
	store.Store
	delay time.Duration
}

func (d *delayedCompleteStore) CompleteAction(ctx context.Context, in store.CompleteInput) (*store.Action, error) {
	time.Sleep(d.delay)
	return d.Store.CompleteAction(ctx, in)
}

func TestChallengerMcpReadAutoInFlightRace(t *testing.T) {
	rawMem := store.NewMemStore()
	st := &delayedCompleteStore{Store: rawMem, delay: 5 * time.Millisecond}
	srv := mcp.NewServer(st, nil, "chal-mcp-race", 30*time.Second)

	const n = 20
	var okCreated, okDedup, leaseErr atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			payload := `{"name":"orders.lookup","arguments":{"order_id":"ord_race","idempotency_key":"chal-read-race"}}`
			resp := srv.HandleRPC(context.Background(), mcp.Request{
				JSONRPC: "2.0",
				ID:      json.RawMessage(fmt.Sprintf("%d", idx+1)),
				Method:  "tools/call",
				Params:  json.RawMessage(payload),
			}, "op-race")
			if resp.Error == nil {
				if m, ok := resp.Result.(map[string]any); ok {
					if d, _ := m["deduplicated"].(bool); d {
						okDedup.Add(1)
					} else {
						okCreated.Add(1)
					}
				}
			} else if resp.Error.Code == mcp.CodePolicyBlocked {
				leaseErr.Add(1)
			} else {
				t.Errorf("unexpected error: %+v", resp.Error)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	snap, err := rawMem.GetSnapshot(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Metrics.TotalActions != 1 || snap.Metrics.Completed != 1 || len(snap.OutboxEvents) != 1 {
		t.Fatalf("expected 1 action, 1 completed, 1 outbox event, got total=%d completed=%d outbox=%d",
			snap.Metrics.TotalActions, snap.Metrics.Completed, len(snap.OutboxEvents))
	}
	t.Logf("MCP 20x delayed CompleteAction breakdown: okCreated=%d okDedup=%d policyBlockedLeaseLost=%d",
		okCreated.Load(), okDedup.Load(), leaseErr.Load())
}
