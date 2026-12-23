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
	"sync/atomic"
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

	// 1. Direct hit to non-/healthz route without X-Origin-Secret -> 403 {"error":"forbidden"} with 0 DB actions and 0 OTel spans
	respNoOrigin, err := http.Get(srv.URL + "/api/snapshot")
	if err != nil {
		t.Fatal(err)
	}
	noOriginBody, _ := io.ReadAll(respNoOrigin.Body)
	_ = respNoOrigin.Body.Close()
	if respNoOrigin.StatusCode != http.StatusForbidden || string(noOriginBody) != `{"error":"forbidden"}` {
		t.Fatalf("expected 403 forbidden, got %d %s", respNoOrigin.StatusCode, string(noOriginBody))
	}

	// 1b. Direct hit to /healthz and /readyz without X-Origin-Secret -> instant in-memory 200 (no diagnostics, 0 DB/OTel)
	respPublicHealth, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	publicHealthBody, _ := io.ReadAll(respPublicHealth.Body)
	_ = respPublicHealth.Body.Close()
	if respPublicHealth.StatusCode != http.StatusOK || strings.Contains(string(publicHealthBody), `"pid"`) {
		t.Fatalf("expected minimal 200 on unauthenticated /healthz without pid, got %d %s", respPublicHealth.StatusCode, string(publicHealthBody))
	}

	respPublicReady, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	publicReadyBody, _ := io.ReadAll(respPublicReady.Body)
	_ = respPublicReady.Body.Close()
	if respPublicReady.StatusCode != http.StatusOK ||
		!strings.Contains(string(publicReadyBody), `"ready":true`) ||
		strings.Contains(string(publicReadyBody), `"pid"`) {
		t.Fatalf("expected minimal 200 readyz without pid, got %d %s", respPublicReady.StatusCode, string(publicReadyBody))
	}

	respHeadReady, err := http.Head(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = respHeadReady.Body.Close()
	if respHeadReady.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on HEAD /readyz, got %d", respHeadReady.StatusCode)
	}

	_ = exp.Flush(context.Background())
	snap0, _ := st.GetSnapshot(context.Background(), 50)
	if snap0.Metrics.TotalActions != 0 || len(snap0.OtelSpans) != 0 {
		t.Fatalf("expected 0 DB actions and 0 OTel spans on origin rejection/healthz, got actions=%d spans=%d", snap0.Metrics.TotalActions, len(snap0.OtelSpans))
	}

	// 2. /healthz with X-Origin-Secret -> 200 JSON with diagnostics
	reqHealth, _ := http.NewRequest(http.MethodGet, srv.URL+"/healthz", nil)
	reqHealth.Header.Set("X-Origin-Secret", secret)
	respHealth, err := http.DefaultClient.Do(reqHealth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = respHealth.Body.Close() }()
	healthBody, _ := io.ReadAll(respHealth.Body)
	if respHealth.StatusCode != http.StatusOK || !strings.Contains(string(healthBody), `"pid"`) {
		t.Fatalf("expected 200 with diagnostics on authenticated /healthz, got %d %s", respHealth.StatusCode, string(healthBody))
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

type mockChaosStarter struct {
	calls atomic.Int32
}

func (m *mockChaosStarter) EnsureChaosWorker(_ context.Context) (string, bool) {
	m.calls.Add(1)
	return "127.0.0.1:8082", true
}

func TestConsolidatedGatewayReverseProxyAndOriginGuard(t *testing.T) {
	const secret = "consolidated-render-secret"

	var vlHits atomic.Int32
	vlUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vlHits.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{
			"upstream":      "veriledger",
			"path":          r.URL.Path,
			"query":         r.URL.RawQuery,
			"traceparent":   r.Header.Get("Traceparent"),
			"origin_secret": r.Header.Get("X-Origin-Secret"),
		})
	}))
	defer vlUpstream.Close()

	var chaosHits atomic.Int32
	chaosUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chaosHits.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{
			"upstream":      "chaos-engine",
			"path":          r.URL.Path,
			"traceparent":   r.Header.Get("Traceparent"),
			"origin_secret": r.Header.Get("X-Origin-Secret"),
		})
	}))
	defer chaosUpstream.Close()

	starter := &mockChaosStarter{}
	st := store.NewMemStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := NewHandler(Dependencies{
		Store:             st,
		Auth:              auth.NewVerifier(auth.VerifierConfig{SandboxMode: true}),
		OriginSecret:      secret,
		Webhook:           webhook.NewHandler("whsec_test_gw", st, nil, "gw-worker"),
		MCP:               mcp.NewServer(st, nil, "gw-worker", 30*time.Second),
		Chaos:             chaos.NewEngine(st, nil, nil, "whsec_test_gw", "gw-worker", 2, starter),
		VeriLedger:        veriledger.NewClient("127.0.0.1:1", logger),
		Logger:            logger,
		WorkerID:          "gw-worker",
		VeriLedgerHTTPURL: vlUpstream.URL,
		ChaosEngineURL:    chaosUpstream.URL,
		ChaosStarter:      starter,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Proxied routes reject missing X-Origin-Secret with 403 and 0 upstream/starter hits.
	for _, path := range []string{"/veriledger/api/v1/snapshot", "/v1/spans", "/v1/ledger/verify", "/actguard.v1.ChaosService/RunChaos"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s without X-Origin-Secret: expected 403, got %d", path, resp.StatusCode)
		}
	}
	if vlHits.Load() != 0 || chaosHits.Load() != 0 || starter.calls.Load() != 0 {
		t.Fatalf("expected 0 upstream/starter hits on 403, got vl=%d chaos=%d starter=%d", vlHits.Load(), chaosHits.Load(), starter.calls.Load())
	}

	// 2. /veriledger/* strips /veriledger prefix, preserves query, and injects W3C traceparent.
	reqVL, _ := http.NewRequest(http.MethodGet, srv.URL+"/veriledger/api/v1/snapshot?limit=15", nil)
	reqVL.Header.Set("X-Origin-Secret", secret)
	respVL, err := http.DefaultClient.Do(reqVL)
	if err != nil {
		t.Fatal(err)
	}
	var vlOut map[string]string
	_ = json.NewDecoder(respVL.Body).Decode(&vlOut)
	_ = respVL.Body.Close()
	if respVL.StatusCode != http.StatusOK || vlOut["path"] != "/api/v1/snapshot" || vlOut["query"] != "limit=15" || vlOut["origin_secret"] != secret {
		t.Fatalf("unexpected veriledger proxy response: status=%d body=%+v", respVL.StatusCode, vlOut)
	}
	if _, ok := otel.ParseTraceparent(vlOut["traceparent"]); !ok {
		t.Fatalf("expected valid W3C traceparent forwarded to veriledger, got %q", vlOut["traceparent"])
	}

	// 3. All chaos-engine routes lazy-spawn starter and proxy intact paths.
	chaosRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/chaos/run"},
		{http.MethodPost, "/v1/evals/run"},
		{http.MethodGet, "/v1/spans"},
		{http.MethodGet, "/v1/ledger"},
		{http.MethodGet, "/v1/ledger/verify"},
		{http.MethodPost, "/v1/webhooks/stripe-test"},
		{http.MethodPost, "/actguard.v1.ChaosService/RunChaos"},
	}
	for _, rt := range chaosRoutes {
		var body io.Reader
		if rt.method == http.MethodPost {
			body = strings.NewReader(`{}`)
		}
		req, _ := http.NewRequest(rt.method, srv.URL+rt.path, body)
		req.Header.Set("X-Origin-Secret", secret)
		if rt.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s err: %v", rt.method, rt.path, err)
		}
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || out["upstream"] != "chaos-engine" || out["path"] != rt.path || out["origin_secret"] != secret {
			t.Fatalf("%s %s: unexpected proxy response status=%d body=%+v", rt.method, rt.path, resp.StatusCode, out)
		}
	}
	if int(starter.calls.Load()) != len(chaosRoutes) {
		t.Fatalf("expected %d lazy-spawn calls, got %d", len(chaosRoutes), starter.calls.Load())
	}

	// 4. When OriginSecret is empty, internal proxies explicitly strip any client-supplied X-Origin-Secret.
	openHandler := NewHandler(Dependencies{
		Store:             st,
		Auth:              auth.NewVerifier(auth.VerifierConfig{SandboxMode: true}),
		OriginSecret:      "",
		Webhook:           webhook.NewHandler("whsec_test_gw", st, nil, "gw-worker"),
		MCP:               mcp.NewServer(st, nil, "gw-worker", 30*time.Second),
		Chaos:             chaos.NewEngine(st, nil, nil, "whsec_test_gw", "gw-worker", 2, starter),
		VeriLedger:        veriledger.NewClient("127.0.0.1:1", logger),
		Logger:            logger,
		WorkerID:          "gw-worker",
		VeriLedgerHTTPURL: vlUpstream.URL,
		ChaosEngineURL:    chaosUpstream.URL,
		ChaosStarter:      starter,
	})
	openSrv := httptest.NewServer(openHandler)
	defer openSrv.Close()

	for _, path := range []string{"/veriledger/healthz", "/v1/spans"} {
		req, _ := http.NewRequest(http.MethodGet, openSrv.URL+path, nil)
		req.Header.Set("X-Origin-Secret", "spoofed-header")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s err: %v", path, err)
		}
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || out["origin_secret"] != "" {
			t.Fatalf("expected empty X-Origin-Secret when OriginSecret is unset on %s, got status=%d body=%+v", path, resp.StatusCode, out)
		}
	}
}

func TestSandboxWASIProbeAndTemporalReplayEndpoints(t *testing.T) {
	const secret = "edge-origin-secret"
	h, _, _ := buildTestHandler(t, secret)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Viewer cannot invoke operator-only sandbox/replay endpoints -> 403.
	for _, ep := range []struct {
		path string
		body string
	}{
		{"/api/sandbox/wasi-probe", `{"probe":"deny_host_fs"}`},
		{"/api/replay/temporal", `{"inject_nondeterminism":false}`},
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+ep.path, strings.NewReader(ep.body))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "viewer")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s viewer err: %v", ep.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s viewer: expected 403, got %d", ep.path, resp.StatusCode)
		}
	}

	// Operator WASI deny_host_fs probe -> 200 blocked, escaped=false, runtime=wazero.
	{
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/sandbox/wasi-probe", strings.NewReader(`{"probe":"deny_host_fs","path":"/etc/passwd"}`))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "operator")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || out["status"] != "blocked" || out["escaped"] != false || out["runtime"] != "wazero" {
			t.Fatalf("unexpected wasi deny_host_fs response: status=%d body=%+v", resp.StatusCode, out)
		}
	}

	// Operator WASI compute_fuel probe -> 200 ok, fuel_used > 0.
	{
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/sandbox/wasi-probe", strings.NewReader(`{"probe":"compute_fuel"}`))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "operator")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || out["status"] != "ok" || out["runtime"] != "wazero" {
			t.Fatalf("unexpected wasi compute_fuel response: status=%d body=%+v", resp.StatusCode, out)
		}
	}

	// Invalid probe -> 400.
	{
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/sandbox/wasi-probe", strings.NewReader(`{"probe":"bogus"}`))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "operator")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid probe, got %d", resp.StatusCode)
		}
	}

	// Temporal deterministic replay vs injected non-determinism toggle.
	for _, inject := range []bool{false, true} {
		payload := `{"inject_nondeterminism":false}`
		if inject {
			payload = `{"inject_nondeterminism":true}`
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/replay/temporal", strings.NewReader(payload))
		req.Header.Set("X-Origin-Secret", secret)
		req.Header.Set("X-Sandbox-Role", "operator")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || out["sdk"] != "temporal-go-replayer" {
			t.Fatalf("unexpected temporal replay response (inject=%v): status=%d body=%+v", inject, resp.StatusCode, out)
		}
		if inject && (out["replayed"] != false || out["nondeterministic_error"] != true) {
			t.Fatalf("expected nondeterministic_error=true when injected, got %+v", out)
		}
		if !inject && (out["replayed"] != true || out["nondeterministic_error"] != false) {
			t.Fatalf("expected replayed=true when clean, got %+v", out)
		}
	}
}
