package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	veriledgerv1 "github.com/JPili/actguard/gen/go/veriledger/v1"
	"github.com/JPili/actguard/gen/go/actguard/v1/actguardv1connect"
	"github.com/JPili/actguard/internal/auth"
	"github.com/JPili/actguard/internal/chaos"
	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/sandbox"
	"github.com/JPili/actguard/internal/store"
	"github.com/JPili/actguard/internal/supervisor"
	"github.com/JPili/actguard/internal/veriledger"
	"github.com/JPili/actguard/internal/webhook"
)

const MaxRESTBodyBytes = 16384

// Dependencies bundles all runtime components required by the HTTP/ConnectRPC router.
type Dependencies struct {
	Store             store.Store
	Auth              *auth.Verifier
	OriginSecret      string
	Webhook           *webhook.Handler
	MCP               *mcp.Server
	Chaos             *chaos.Engine
	VeriLedger        *veriledger.Client
	OTel              *otel.Exporter
	Logger            *slog.Logger
	WorkerID          string
	VeriLedgerHTTPURL string
	ChaosEngineURL    string
	ChaosStarter      chaos.WorkerStarter
}

// NewHandler builds the complete HTTP router (REST + ConnectRPC + MCP + Stripe webhook +
// optional consolidated PID 1 gateway reverse-proxy routes) guarded by constant-time
// X-Origin-Secret on non-/healthz routes and RBAC middleware.
func NewHandler(deps Dependencies) http.Handler {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.WorkerID == "" {
		deps.WorkerID = "actguard-api"
	}

	s := &server{deps: deps}

	publicMux := http.NewServeMux()
	publicMux.HandleFunc("GET /healthz", s.handleHealthz)
	publicMux.HandleFunc("GET /readyz", s.handleReadyz)
	publicMux.Handle("POST /api/webhooks/stripe", requireJSONContentType(deps.Webhook))

	protectedMux := http.NewServeMux()

	// Viewer routes
	protectedMux.Handle("GET /api/snapshot", auth.RequireRoles(auth.RoleViewer, auth.RoleOperator, auth.RoleApprover)(http.HandlerFunc(s.handleGetSnapshot)))
	protectedMux.Handle("GET /api/actions/{id}", auth.RequireRoles(auth.RoleViewer, auth.RoleOperator, auth.RoleApprover)(http.HandlerFunc(s.handleGetAction)))
	protectedMux.Handle("GET /api/traces", auth.RequireRoles(auth.RoleViewer, auth.RoleOperator, auth.RoleApprover)(http.HandlerFunc(s.handleGetTraces)))

	// Operator routes
	protectedMux.Handle("POST /api/actions", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleSubmitAction))))
	protectedMux.Handle("POST /api/actions/{id}/reconcile", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleReconcileAction))))
	protectedMux.Handle("POST /api/actions/{id}/rollback", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleRollbackAction))))
	protectedMux.Handle("POST /api/chaos/run", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleRunChaos))))
	protectedMux.Handle("POST /api/sandbox/wasi-probe", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleWASIProbe))))
	protectedMux.Handle("POST /api/replay/temporal", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(http.HandlerFunc(s.handleTemporalReplay))))
	protectedMux.Handle("POST /mcp", auth.RequireRoles(auth.RoleOperator)(requireJSONContentType(deps.MCP)))
	protectedMux.Handle("POST /internal/kafka-heartbeat", auth.RequireRoles(auth.RoleOperator)(http.HandlerFunc(s.handleKafkaHeartbeat)))

	// Approver routes
	protectedMux.Handle("POST /api/actions/{id}/approve", auth.RequireRoles(auth.RoleApprover)(requireJSONContentType(http.HandlerFunc(s.handleApproveAction))))
	protectedMux.Handle("POST /api/actions/{id}/reject", auth.RequireRoles(auth.RoleApprover)(requireJSONContentType(http.HandlerFunc(s.handleRejectAction))))

	// ConnectRPC ActGuardService
	rpcServer := connect.NewServer()
	actguardv1connect.RegisterActGuardServiceHandler(rpcServer, &connectHandler{deps: deps})
	connecthttp.Mount(protectedMux, rpcServer)

	authedHandler := deps.Auth.Middleware(protectedMux)
	veriledgerProxy := newLocalReverseProxy(deps.VeriLedgerHTTPURL, "/veriledger", deps.OriginSecret, deps.Logger)
	chaosProxy := newLocalReverseProxy(deps.ChaosEngineURL, "", deps.OriginSecret, deps.Logger)

	protectedRoot := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tc, ok := otel.ParseTraceparent(r.Header.Get("Traceparent")); ok {
			r = r.WithContext(otel.WithTraceContext(r.Context(), tc))
		}
		if veriledgerProxy != nil && isVeriLedgerProxyPath(r.URL.Path) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, 65536)
			}
			veriledgerProxy.ServeHTTP(w, r)
			return
		}
		if chaosProxy != nil && isChaosEngineProxyPath(r.URL.Path) {
			if deps.ChaosStarter != nil {
				_, _ = deps.ChaosStarter.EnsureChaosWorker(r.Context())
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, 65536)
			}
			chaosProxy.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/webhooks/stripe" {
			publicMux.ServeHTTP(w, r)
			return
		}
		authedHandler.ServeHTTP(w, r)
	})

	guarded := auth.OriginGuard(deps.OriginSecret, protectedRoot)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GET/HEAD /healthz and /readyz serve instant in-memory liveness/readiness responses
		// (0 Neon/Kafka/OTel work) so Render/Kubernetes and edge wake probes succeed without
		// X-Origin-Secret while omitting runtime diagnostics when unauthenticated.
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			switch r.URL.Path {
			case "/healthz":
				s.handleHealthz(w, r)
				return
			case "/readyz":
				s.handleReadyz(w, r)
				return
			}
		}
		guarded.ServeHTTP(w, r)
	})
}

type server struct {
	deps Dependencies
}

func hasValidOriginSecret(expected, got string) bool {
	if expected == "" {
		return true
	}
	eb := []byte(expected)
	gb := []byte(got)
	return len(eb) == len(gb) && subtle.ConstantTimeCompare(gb, eb) == 1
}

func isVeriLedgerProxyPath(p string) bool {
	return p == "/veriledger" || strings.HasPrefix(p, "/veriledger/")
}

func isChaosEngineProxyPath(p string) bool {
	return p == "/v1/chaos" || strings.HasPrefix(p, "/v1/chaos/") ||
		p == "/v1/evals" || strings.HasPrefix(p, "/v1/evals/") ||
		p == "/v1/spans" || strings.HasPrefix(p, "/v1/spans/") ||
		p == "/v1/ledger" || strings.HasPrefix(p, "/v1/ledger/") ||
		p == "/v1/webhooks/stripe-test" ||
		strings.HasPrefix(p, "/actguard.v1.ChaosService/")
}

func newLocalReverseProxy(rawTarget, stripPrefix, originSecret string, logger *slog.Logger) *httputil.ReverseProxy {
	rawTarget = strings.TrimSpace(rawTarget)
	if rawTarget == "" {
		return nil
	}
	parsed, err := url.Parse(rawTarget)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		if logger != nil {
			logger.Warn("ignoring invalid local reverse proxy target", "target", rawTarget, "err", err)
		}
		return nil
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   8,
	}
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(parsed)
			if stripPrefix != "" {
				trimmed := strings.TrimPrefix(pr.In.URL.Path, stripPrefix)
				if trimmed == "" {
					trimmed = "/"
				}
				pr.Out.URL.Path = trimmed
				pr.Out.URL.RawPath = ""
			}
			if originSecret != "" {
				pr.Out.Header.Set("X-Origin-Secret", originSecret)
			} else {
				pr.Out.Header.Del("X-Origin-Secret")
			}
			if pr.Out.Header.Get("Traceparent") == "" {
				pr.Out.Header.Set("Traceparent", otel.FormatTraceparent(pr.In.Context()))
			}
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			if logger != nil {
				logger.Warn("local gateway upstream unavailable", "path", r.URL.Path, "target", parsed.Host, "err", proxyErr)
			}
			writeError(w, http.StatusBadGateway, "upstream_unavailable")
		},
	}
}

func (s *server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":  true,
		"status": "ok",
	})
}

func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.deps.OriginSecret != "" && !hasValidOriginSecret(s.deps.OriginSecret, r.Header.Get("X-Origin-Secret")) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
		})
		return
	}
	maxChaos := 2
	if s.deps.Chaos != nil {
		maxChaos = s.deps.Chaos.MaxInflight()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "ok",
		"pid":                  os.Getpid(),
		"rss_bytes":            supervisor.ReadRSSBytes(),
		"veriledger_connected": s.deps.VeriLedger.IsConnected(),
		"max_inflight_chaos":   maxChaos,
	})
}

func (s *server) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	snap, err := s.deps.Store.GetSnapshot(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_query_failed")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *server) handleGetAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	act, transitions, err := s.deps.Store.GetAction(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		writeError(w, http.StatusInternalServerError, "get_action_failed")
		return
	}
	if transitions == nil {
		transitions = []store.ActionTransition{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"action":      act,
		"transitions": transitions,
	})
}

func (s *server) handleGetTraces(w http.ResponseWriter, r *http.Request) {
	traceID := strings.TrimSpace(r.URL.Query().Get("trace_id"))
	if traceID == "" {
		writeError(w, http.StatusBadRequest, "missing_trace_id")
		return
	}
	spans, err := s.deps.Store.QueryTraces(r.Context(), traceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "trace_query_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"trace_id": traceID,
		"spans":    spans,
	})
}

type submitActionBody struct {
	IdempotencyKey  string          `json:"idempotency_key"`
	TenantID        string          `json:"tenant_id"`
	ActionType      string          `json:"action_type"`
	TargetResource  string          `json:"target_resource"`
	AmountCents     int64           `json:"amount_cents"`
	Currency        string          `json:"currency"`
	Payload         json.RawMessage `json:"payload"`
	PayloadJSON     string          `json:"payload_json"`
	RequireApproval bool            `json:"require_approval"`
	RiskTier        string          `json:"risk_tier"`
	RequesterID     string          `json:"requester_id"`
}

func (s *server) handleSubmitAction(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "api.submit_action", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	var body submitActionBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	if strings.TrimSpace(body.IdempotencyKey) == "" || strings.TrimSpace(body.ActionType) == "" || strings.TrimSpace(body.TargetResource) == "" {
		spanStatus = "ERROR"
		writeError(w, http.StatusBadRequest, "missing_required_fields")
		return
	}
	if body.AmountCents < 0 {
		spanStatus = "ERROR"
		writeError(w, http.StatusBadRequest, "invalid_amount_cents")
		return
	}

	payload := body.Payload
	if len(payload) == 0 && body.PayloadJSON != "" {
		if !json.Valid([]byte(body.PayloadJSON)) {
			spanStatus = "ERROR"
			writeError(w, http.StatusBadRequest, "invalid_payload_json")
			return
		}
		payload = json.RawMessage(body.PayloadJSON)
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	requester := resolveActorID(ctx, s.deps.Auth, body.RequesterID)

	traceID := otel.EnsureTraceID(ctx)
	act, dedup, err := s.deps.Store.SubmitAction(ctx, store.SubmitActionInput{
		IdempotencyKey:  body.IdempotencyKey,
		TenantID:        body.TenantID,
		ActionType:      body.ActionType,
		TargetResource:  body.TargetResource,
		PayloadJSON:     payload,
		AmountCents:     body.AmountCents,
		Currency:        body.Currency,
		RequireApproval: body.RequireApproval,
		RiskTier:        body.RiskTier,
		RequesterID:     requester,
		TraceID:         traceID,
		StartInFlight:   false,
		LeaseOwner:      s.deps.WorkerID,
	})
	if err != nil {
		spanStatus = "ERROR"
		writeError(w, http.StatusInternalServerError, "submit_action_failed")
		return
	}

	status := http.StatusCreated
	if dedup {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"deduplicated": dedup,
		"action":       act,
	})
}

type approveRejectBody struct {
	ApproverID string `json:"approver_id"`
	Comment    string `json:"comment"`
	Reason     string `json:"reason"`
}

func (s *server) handleApproveAction(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "api.approve_action", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	var body approveRejectBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	approverID := resolveActorID(ctx, s.deps.Auth, body.ApproverID)

	act, err := s.deps.Store.ApproveAction(ctx, r.PathValue("id"), approverID, body.Comment, otel.EnsureTraceID(ctx))
	if err != nil {
		spanStatus = "ERROR"
		writeStoreMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": act})
}

func (s *server) handleRejectAction(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "api.reject_action", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	var body approveRejectBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	approverID := resolveActorID(ctx, s.deps.Auth, body.ApproverID)

	act, err := s.deps.Store.RejectAction(ctx, r.PathValue("id"), approverID, body.Reason, otel.EnsureTraceID(ctx))
	if err != nil {
		spanStatus = "ERROR"
		writeStoreMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": act})
}

type reconcileBody struct {
	Resolution    string `json:"resolution"`
	ExternalRefID string `json:"external_ref_id"`
	ActorID       string `json:"actor_id"`
}

func (s *server) handleReconcileAction(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "api.reconcile_action", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	var body reconcileBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	actorID := resolveActorID(ctx, s.deps.Auth, body.ActorID)
	res := strings.ToUpper(strings.TrimSpace(body.Resolution))
	if res == "" {
		res = store.ReconcileAbortSafe
	}

	traceID := otel.EnsureTraceID(ctx)
	act, err := s.deps.Store.ReconcileAction(ctx, r.PathValue("id"), res, body.ExternalRefID, actorID, traceID)
	if err != nil {
		spanStatus = "ERROR"
		writeStoreMutationError(w, err)
		return
	}
	recordVeriLedgerPostCommit(ctx, s.deps.VeriLedger, act, traceID)
	writeJSON(w, http.StatusOK, map[string]any{"action": act})
}

type rollbackBody struct {
	ActorID string `json:"actor_id"`
	Reason  string `json:"reason"`
}

func (s *server) handleRollbackAction(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "api.rollback_action", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	var body rollbackBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	actorID := resolveActorID(ctx, s.deps.Auth, body.ActorID)

	traceID := otel.EnsureTraceID(ctx)
	act, err := s.deps.Store.RollbackAction(ctx, r.PathValue("id"), actorID, body.Reason, traceID)
	if err != nil {
		spanStatus = "ERROR"
		writeStoreMutationError(w, err)
		return
	}
	recordVeriLedgerPostCommit(ctx, s.deps.VeriLedger, act, traceID)
	writeJSON(w, http.StatusOK, map[string]any{"action": act})
}

type runChaosBody struct {
	Preset      string `json:"preset"`
	Concurrency int    `json:"concurrency"`
}

func (s *server) handleRunChaos(w http.ResponseWriter, r *http.Request) {
	var body runChaosBody
	if !decodeRESTJSON(w, r, &body) {
		return
	}
	if !chaos.IsValidPreset(body.Preset) {
		writeError(w, http.StatusBadRequest, "invalid_chaos_preset")
		return
	}
	res, err := s.deps.Chaos.Run(r.Context(), body.Preset, body.Concurrency)
	if err != nil {
		if errors.Is(err, chaos.ErrChaosBusy) {
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, "chaos_concurrency_limit_reached")
			return
		}
		writeError(w, http.StatusInternalServerError, "chaos_run_failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type wasiProbeBody struct {
	Probe string `json:"probe"`
	Path  string `json:"path"`
}

func (s *server) handleWASIProbe(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var endSpan func(string, map[string]any)
	if s.deps.OTel != nil {
		ctx, endSpan = s.deps.OTel.StartSpan(ctx, "api.sandbox.wasi_probe", nil)
	}
	spanStatus := "OK"
	defer func() {
		if endSpan != nil {
			endSpan(spanStatus, nil)
		}
	}()

	var body wasiProbeBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	res, err := sandbox.RunWASIProbe(ctx, body.Probe, body.Path)
	if err != nil {
		spanStatus = "ERROR"
		if errors.Is(err, sandbox.ErrInvalidProbe) {
			writeError(w, http.StatusBadRequest, sandbox.ErrInvalidProbe.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "wasi_probe_failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type temporalReplayBody struct {
	InjectNondeterminism bool `json:"inject_nondeterminism"`
}

func (s *server) handleTemporalReplay(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var endSpan func(string, map[string]any)
	if s.deps.OTel != nil {
		ctx, endSpan = s.deps.OTel.StartSpan(ctx, "api.replay.temporal", nil)
	}
	spanStatus := "OK"
	defer func() {
		if endSpan != nil {
			endSpan(spanStatus, nil)
		}
	}()

	var body temporalReplayBody
	if !decodeRESTJSON(w, r, &body) {
		spanStatus = "ERROR"
		return
	}
	res, err := sandbox.RunTemporalReplay(ctx, body.InjectNondeterminism)
	if err != nil {
		spanStatus = "ERROR"
		writeError(w, http.StatusInternalServerError, "temporal_replay_failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleKafkaHeartbeat(w http.ResponseWriter, r *http.Request) {
	ctx, endSpan := s.deps.OTel.StartSpan(r.Context(), "internal.kafka_heartbeat", nil)
	spanStatus := "OK"
	defer func() { endSpan(spanStatus, nil) }()

	events, err := s.deps.Store.PublishPendingOutbox(ctx, 50)
	if err != nil {
		spanStatus = "ERROR"
		writeError(w, http.StatusInternalServerError, "outbox_publish_failed")
		return
	}
	for _, ev := range events {
		_, _ = s.deps.VeriLedger.VerifyIntegrity(ctx, ev.AggregateID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "ok",
		"published_count":      len(events),
		"events":               events,
		"veriledger_connected": s.deps.VeriLedger.IsConnected(),
	})
}

// resolveActorID binds actor identity strictly to authenticated JWT actor.ID in fail-closed mode,
// only permitting request-supplied actor override in explicit SandboxMode.
func resolveActorID(ctx context.Context, verifier *auth.Verifier, supplied string) string {
	actor, ok := auth.ActorFromContext(ctx)
	if verifier != nil && !verifier.SandboxMode() {
		if ok {
			return actor.ID
		}
		return ""
	}
	if supplied != "" {
		return supplied
	}
	if ok {
		return actor.ID
	}
	return ""
}

func recordVeriLedgerPostCommit(ctx context.Context, vl *veriledger.Client, act *store.Action, traceID string) {
	if vl == nil || act == nil {
		return
	}
	vl.RecordJournalEntry(ctx, &veriledgerv1.RecordJournalEntryRequest{
		IdempotencyKey: "vl:" + act.ID + ":" + act.State,
		ActionId:       act.ID,
		AccountDebit:   "actguard.escrow",
		AccountCredit:  "actguard." + strings.ToLower(act.State),
		AmountCents:    act.AmountCents,
		Currency:       act.Currency,
		TraceId:        traceID,
	})
}

func requireJSONContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if !strings.HasPrefix(ct, "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decodeRESTJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxRESTBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body")
		return false
	}
	if len(raw) > MaxRESTBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return false
	}
	if !utf8.Valid(raw) {
		writeError(w, http.StatusBadRequest, "invalid_utf8")
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "trailing_json_data")
		return false
	}
	return true
}

func writeStoreMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrFourEyesViolation):
		writeError(w, http.StatusForbidden, store.ErrFourEyesViolation.Error())
	case errors.Is(err, store.ErrAlreadyRolledBack):
		writeError(w, http.StatusConflict, store.ErrAlreadyRolledBack.Error())
	case errors.Is(err, store.ErrInvalidStateTransition):
		writeError(w, http.StatusConflict, store.ErrInvalidStateTransition.Error())
	case errors.Is(err, store.ErrLeaseLost):
		writeError(w, http.StatusConflict, store.ErrLeaseLost.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
