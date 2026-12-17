package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	actguardv1 "github.com/JPili/actguard/gen/go/actguard/v1"
	"github.com/JPili/actguard/gen/go/actguard/v1/actguardv1connect"
	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/chaos"
	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
	"github.com/JPili/actguard/internal/veriledger"
	"github.com/JPili/actguard/internal/webhook"
)

func buildTestHandler(t *testing.T, originSecret string) (http.Handler, *store.MemStore, *otel.Exporter) {
	t.Helper()
	st := store.NewMemStore()
	exp := otel.NewExporter(otel.Config{ServiceName: "actguard-test", Sink: st, FlushEvery: 20 * time.Millisecond})
	exp.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = exp.Close(ctx)
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mcpSrv := mcp.NewServer(st, exp, "test-worker", 30*time.Second)
	wh := webhook.NewHandler("whsec_test_api", st, exp, "test-worker")
	vl := veriledger.NewClient("127.0.0.1:1", logger)
	chaosEng := chaos.NewEngine(st, exp, mcpSrv, "whsec_test_api", "test-worker", 2, nil)
	verifier := auth.NewVerifier(auth.VerifierConfig{SandboxMode: true})

	h := NewHandler(Dependencies{
		Store:        st,
		Auth:         verifier,
		OriginSecret: originSecret,
		Webhook:      wh,
		MCP:          mcpSrv,
		Chaos:        chaosEng,
		VeriLedger:   vl,
		OTel:         exp,
		Logger:       logger,
		WorkerID:     "test-worker",
	})
	return h, st, exp
}

func TestRESTAndRBACAndBodyCapsAndConnectRPC(t *testing.T) {
	const secret = "edge-origin-secret"
	h, st, exp := buildTestHandler(t, secret)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Direct hit without X-Origin-Secret -> 403 {"error":"forbidden"} with 0 DB actions and 0 OTel spans
	respNoOrigin, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	noOriginBody, _ := io.ReadAll(respNoOrigin.Body)
	_ = respNoOrigin.Body.Close()
	if respNoOrigin.StatusCode != http.StatusForbidden || string(noOriginBody) != `{"error":"forbidden"}` {
		t.Fatalf("expected 403 forbidden, got %d %s", respNoOrigin.StatusCode, string(noOriginBody))
	}
	_ = exp.Flush(context.Background())
	snap0, _ := st.GetSnapshot(context.Background(), 50)
	if snap0.Metrics.TotalActions != 0 || len(snap0.OtelSpans) != 0 {
		t.Fatalf("expected 0 DB actions and 0 OTel spans on origin rejection, got actions=%d spans=%d", snap0.Metrics.TotalActions, len(snap0.OtelSpans))
	}

	// 2. /healthz with X-Origin-Secret -> 200 JSON
	reqHealth, _ := http.NewRequest(http.MethodGet, srv.URL+"/healthz", nil)
	reqHealth.Header.Set("X-Origin-Secret", secret)
	respHealth, err := http.DefaultClient.Do(reqHealth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = respHealth.Body.Close() }()
	if respHealth.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", respHealth.StatusCode)
	}

	// 3. POST without Content-Type: application/json -> 415
	req415, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(`{}`))
	req415.Header.Set("X-Origin-Secret", secret)
	req415.Header.Set("X-Sandbox-Role", "operator")
	req415.Header.Set("Content-Type", "text/plain")
	resp415, err := http.DefaultClient.Do(req415)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", resp415.StatusCode)
	}

	// 4. POST > 16384 B -> 413
	oversize := `{"idempotency_key":"k","action_type":"a","target_resource":"r","payload":{"pad":"` + strings.Repeat("x", MaxRESTBodyBytes) + `"}}`
	req413, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(oversize))
	req413.Header.Set("X-Origin-Secret", secret)
	req413.Header.Set("X-Sandbox-Role", "operator")
	req413.Header.Set("Content-Type", "application/json")
	resp413, err := http.DefaultClient.Do(req413)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp413.Body.Close()
	if resp413.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", resp413.StatusCode)
	}

	// 5. Viewer cannot POST /api/actions -> 403
	reqViewerPost, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(`{"idempotency_key":"k1","action_type":"stripe.refund","target_resource":"ch_1","require_approval":true}`))
	reqViewerPost.Header.Set("X-Origin-Secret", secret)
	reqViewerPost.Header.Set("X-Sandbox-Role", "viewer")
	reqViewerPost.Header.Set("Content-Type", "application/json")
	respViewerPost, err := http.DefaultClient.Do(reqViewerPost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respViewerPost.Body.Close()
	if respViewerPost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST /api/actions, got %d", respViewerPost.StatusCode)
	}

	// 6. Operator submits action -> 201, same actor approver fails four-eyes -> 403, distinct approver succeeds -> 200
	reqSub, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(`{"idempotency_key":"k-rest-1","action_type":"stripe.refund","target_resource":"ch_1","amount_cents":500,"require_approval":true}`))
	reqSub.Header.Set("X-Origin-Secret", secret)
	reqSub.Header.Set("X-Sandbox-Role", "operator")
	reqSub.Header.Set("X-Actor-Id", "alice")
	reqSub.Header.Set("Content-Type", "application/json")
	respSub, err := http.DefaultClient.Do(reqSub)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = respSub.Body.Close() }()
	if respSub.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", respSub.StatusCode)
	}
	var subOut struct {
		Deduplicated bool         `json:"deduplicated"`
		Action       store.Action `json:"action"`
	}
	_ = json.NewDecoder(respSub.Body).Decode(&subOut)
	if subOut.Action.ID == "" || subOut.Deduplicated {
		t.Fatalf("unexpected submit output: %+v", subOut)
	}

	// Same actor approve -> 403 four_eyes_violation
	reqSelfApp, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/approve", bytes.NewReader([]byte(`{"comment":"self"}`)))
	reqSelfApp.Header.Set("X-Origin-Secret", secret)
	reqSelfApp.Header.Set("X-Sandbox-Role", "approver")
	reqSelfApp.Header.Set("X-Actor-Id", "alice")
	reqSelfApp.Header.Set("Content-Type", "application/json")
	respSelfApp, err := http.DefaultClient.Do(reqSelfApp)
	if err != nil {
		t.Fatal(err)
	}
	_ = respSelfApp.Body.Close()
	if respSelfApp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 four_eyes_violation, got %d", respSelfApp.StatusCode)
	}

	// Distinct actor approve -> 200
	reqApp, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/approve", bytes.NewReader([]byte(`{"comment":"ok"}`)))
	reqApp.Header.Set("X-Origin-Secret", secret)
	reqApp.Header.Set("X-Sandbox-Role", "approver")
	reqApp.Header.Set("X-Actor-Id", "bob")
	reqApp.Header.Set("Content-Type", "application/json")
	respApp, err := http.DefaultClient.Do(reqApp)
	if err != nil {
		t.Fatal(err)
	}
	_ = respApp.Body.Close()
	if respApp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on distinct approve, got %d", respApp.StatusCode)
	}

	// 7. RunChaos via REST & verify Snapshot BIGINT string fields
	reqChaos, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/chaos/run", strings.NewReader(`{"preset":"mcp_tool_smuggling","concurrency":5}`))
	reqChaos.Header.Set("X-Origin-Secret", secret)
	reqChaos.Header.Set("X-Sandbox-Role", "operator")
	reqChaos.Header.Set("Content-Type", "application/json")
	respChaos, err := http.DefaultClient.Do(reqChaos)
	if err != nil {
		t.Fatal(err)
	}
	_ = respChaos.Body.Close()
	if respChaos.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on chaos run, got %d", respChaos.StatusCode)
	}

	_ = exp.Flush(context.Background())

	reqSnap, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/snapshot", nil)
	reqSnap.Header.Set("X-Origin-Secret", secret)
	respSnap, err := http.DefaultClient.Do(reqSnap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = respSnap.Body.Close() }()
	if respSnap.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on snapshot, got %d", respSnap.StatusCode)
	}
	var snapJSON map[string]any
	_ = json.NewDecoder(respSnap.Body).Decode(&snapJSON)
	spans := snapJSON["otel_spans"].([]any)
	if len(spans) == 0 {
		t.Fatal("expected otel_spans in snapshot")
	}
	firstSpan := spans[0].(map[string]any)
	if _, isStr := firstSpan["seq_id"].(string); !isStr {
		t.Fatalf("expected seq_id to be serialized as JSON string, got %T", firstSpan["seq_id"])
	}
	if _, isStr := firstSpan["start_time_ns"].(string); !isStr {
		t.Fatalf("expected start_time_ns to be serialized as JSON string, got %T", firstSpan["start_time_ns"])
	}

	// 8. ConnectRPC client call over HTTP
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Origin-Secret", secret)
			req.Header.Set("X-Sandbox-Role", "viewer")
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
	rpcClient := actguardv1connect.NewActGuardServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, srv.URL)))
	rpcSnap, err := rpcClient.GetSnapshot(context.Background(), &actguardv1.GetSnapshotRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ConnectRPC GetSnapshot failed: %v", err)
	}
	if rpcSnap.GetMetrics().GetTotalActions() == 0 {
		t.Fatal("expected non-zero actions in ConnectRPC GetSnapshot")
	}

	// 9. GET /api/actions/{id}, GET /api/traces, POST /internal/kafka-heartbeat, and Rollback 409
	reqGetAct, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/actions/"+subOut.Action.ID, nil)
	reqGetAct.Header.Set("X-Origin-Secret", secret)
	reqGetAct.Header.Set("X-Sandbox-Role", "viewer")
	respGetAct, err := http.DefaultClient.Do(reqGetAct)
	if err != nil {
		t.Fatal(err)
	}
	_ = respGetAct.Body.Close()
	if respGetAct.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/actions/{id}, got %d", respGetAct.StatusCode)
	}

	// Claim & complete the approved action, then rollback via REST (200) and repeat (409 already_rolled_back)
	claimed, err := st.ClaimActionByID(context.Background(), subOut.Action.ID, "test-worker", 30*time.Second)
	if err != nil {
		t.Fatalf("claim error: %v", err)
	}
	if _, err := st.CompleteAction(context.Background(), store.CompleteInput{
		ActionID:     claimed.ID,
		LeaseOwner:   "test-worker",
		AttemptCount: claimed.AttemptCount,
	}); err != nil {
		t.Fatalf("complete error: %v", err)
	}

	reqRB1, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/rollback", strings.NewReader(`{"reason":"customer_cancel"}`))
	reqRB1.Header.Set("X-Origin-Secret", secret)
	reqRB1.Header.Set("X-Sandbox-Role", "operator")
	reqRB1.Header.Set("Content-Type", "application/json")
	respRB1, err := http.DefaultClient.Do(reqRB1)
	if err != nil {
		t.Fatal(err)
	}
	_ = respRB1.Body.Close()
	if respRB1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first rollback, got %d", respRB1.StatusCode)
	}

	reqRB2, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/rollback", strings.NewReader(`{"reason":"dup"}`))
	reqRB2.Header.Set("X-Origin-Secret", secret)
	reqRB2.Header.Set("X-Sandbox-Role", "operator")
	reqRB2.Header.Set("Content-Type", "application/json")
	respRB2, err := http.DefaultClient.Do(reqRB2)
	if err != nil {
		t.Fatal(err)
	}
	rb2Body, _ := io.ReadAll(respRB2.Body)
	_ = respRB2.Body.Close()
	if respRB2.StatusCode != http.StatusConflict || !strings.Contains(string(rb2Body), "already_rolled_back") {
		t.Fatalf("expected 409 already_rolled_back, got %d %s", respRB2.StatusCode, string(rb2Body))
	}

	reqHB, _ := http.NewRequest(http.MethodPost, srv.URL+"/internal/kafka-heartbeat", nil)
	reqHB.Header.Set("X-Origin-Secret", secret)
	reqHB.Header.Set("X-Sandbox-Role", "operator")
	respHB, err := http.DefaultClient.Do(reqHB)
	if err != nil {
		t.Fatal(err)
	}
	hbBody, _ := io.ReadAll(respHB.Body)
	_ = respHB.Body.Close()
	if respHB.StatusCode != http.StatusOK || !strings.Contains(string(hbBody), `"published_count"`) {
		t.Fatalf("expected 200 heartbeat, got %d %s", respHB.StatusCode, string(hbBody))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, sub, role, iss, aud string) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1"})
	cb, _ := json.Marshal(map[string]any{
		"iss":  iss,
		"aud":  aud,
		"sub":  sub,
		"role": role,
		"exp":  time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign rs256: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestFailClosedJWTPreventsFourEyesSpoofingAndNegativeAmount(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": "k1",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	const (
		issuer   = "https://issuer.actguard.test"
		audience = "actguard-api"
		secret   = "edge-origin-secret"
	)

	st := store.NewMemStore()
	exp := otel.NewExporter(otel.Config{ServiceName: "actguard-test", Sink: st, FlushEvery: 20 * time.Millisecond})
	exp.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = exp.Close(ctx)
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mcpSrv := mcp.NewServer(st, exp, "test-worker", 30*time.Second)
	wh := webhook.NewHandler("whsec_test_api", st, exp, "test-worker")
	vl := veriledger.NewClient("127.0.0.1:1", logger)
	chaosEng := chaos.NewEngine(st, exp, mcpSrv, "whsec_test_api", "test-worker", 2, nil)
	verifier := auth.NewVerifier(auth.VerifierConfig{
		SandboxMode: false,
		JWKSURL:     jwksSrv.URL,
		Issuer:      issuer,
		Audience:    audience,
	})

	h := NewHandler(Dependencies{
		Store:        st,
		Auth:         verifier,
		OriginSecret: secret,
		Webhook:      wh,
		MCP:          mcpSrv,
		Chaos:        chaosEng,
		VeriLedger:   vl,
		OTel:         exp,
		Logger:       logger,
		WorkerID:     "test-worker",
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	aliceOpJWT := signTestRS256JWT(t, priv, "alice", "operator", issuer, audience)
	aliceAppJWT := signTestRS256JWT(t, priv, "alice", "approver", issuer, audience)

	// 1. REST SubmitAction with spoofed requester_id="bob" -> must persist requester_id="alice".
	reqSub, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions", strings.NewReader(`{"idempotency_key":"fc-1","action_type":"stripe.refund","target_resource":"ch_fc","amount_cents":500,"require_approval":true,"requester_id":"bob"}`))
	reqSub.Header.Set("X-Origin-Secret", secret)
	reqSub.Header.Set("Authorization", "Bearer "+aliceOpJWT)
	reqSub.Header.Set("Content-Type", "application/json")
	respSub, err := http.DefaultClient.Do(reqSub)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = respSub.Body.Close() }()
	if respSub.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", respSub.StatusCode)
	}
	var subOut struct {
		Action store.Action `json:"action"`
	}
	_ = json.NewDecoder(respSub.Body).Decode(&subOut)
	if subOut.Action.RequesterID != "alice" {
		t.Fatalf("expected requester_id bound to JWT sub alice, got %q", subOut.Action.RequesterID)
	}

	// 2. REST ApproveAction by alice spoofing approver_id="bob" -> must resolve alice and fail 403 four_eyes_violation.
	reqApp, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/actions/"+subOut.Action.ID+"/approve", strings.NewReader(`{"approver_id":"bob","comment":"spoof"}`))
	reqApp.Header.Set("X-Origin-Secret", secret)
	reqApp.Header.Set("Authorization", "Bearer "+aliceAppJWT)
	reqApp.Header.Set("Content-Type", "application/json")
	respApp, err := http.DefaultClient.Do(reqApp)
	if err != nil {
		t.Fatal(err)
	}
	appBody, _ := io.ReadAll(respApp.Body)
	_ = respApp.Body.Close()
	if respApp.StatusCode != http.StatusForbidden || !strings.Contains(string(appBody), "four_eyes_violation") {
		t.Fatalf("expected 403 four_eyes_violation when JWT alice spoofs approver_id=bob, got %d %s", respApp.StatusCode, string(appBody))
	}

	// 3. ConnectRPC SubmitAction with spoofed requester_id="bob", negative amount_cents validation, and ApproveAction spoof guard.
	opClient := actguardv1connect.NewActGuardServiceClient(connect.NewClient(connecthttp.NewTransport(&http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Origin-Secret", secret)
			req.Header.Set("Authorization", "Bearer "+aliceOpJWT)
			return http.DefaultTransport.RoundTrip(req)
		}),
	}, srv.URL)))

	_, negErr := opClient.SubmitAction(context.Background(), &actguardv1.SubmitActionRequest{
		IdempotencyKey: "fc-neg",
		ActionType:     "stripe.refund",
		TargetResource: "ch_neg",
		AmountCents:    -100,
	})
	if connect.CodeOf(negErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for negative amount_cents, got %v", negErr)
	}

	rpcSub, err := opClient.SubmitAction(context.Background(), &actguardv1.SubmitActionRequest{
		IdempotencyKey:  "fc-rpc-1",
		ActionType:      "stripe.refund",
		TargetResource:  "ch_rpc_fc",
		AmountCents:     900,
		RequireApproval: true,
		RequesterId:     "bob",
	})
	if err != nil {
		t.Fatalf("ConnectRPC SubmitAction failed: %v", err)
	}
	if rpcSub.GetAction().GetRequesterId() != "alice" {
		t.Fatalf("expected ConnectRPC requester_id=alice, got %q", rpcSub.GetAction().GetRequesterId())
	}

	appClient := actguardv1connect.NewActGuardServiceClient(connect.NewClient(connecthttp.NewTransport(&http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Origin-Secret", secret)
			req.Header.Set("Authorization", "Bearer "+aliceAppJWT)
			return http.DefaultTransport.RoundTrip(req)
		}),
	}, srv.URL)))

	_, spoofAppErr := appClient.ApproveAction(context.Background(), &actguardv1.ApproveActionRequest{
		ActionId:   rpcSub.GetAction().GetId(),
		ApproverId: "bob",
	})
	if connect.CodeOf(spoofAppErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied four-eyes on ConnectRPC spoofed approver_id, got %v", spoofAppErr)
	}
}
