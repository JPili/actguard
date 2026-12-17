package veriledger

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	veriledgerv1 "github.com/JPili/actguard/gen/go/veriledger/v1"
	"github.com/JPili/actguard/gen/go/veriledger/v1/veriledgerv1connect"
	"github.com/JPili/actguard/internal/otel"
)

type traceparentRoundTripper struct {
	base http.RoundTripper
}

func (t traceparentRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header.Get("Traceparent") == "" {
		clone.Header.Set("Traceparent", otel.FormatTraceparent(clone.Context()))
	}
	return t.base.RoundTrip(clone)
}

// Client wraps VeriLedgerService over HTTP/2 h2c gRPC with non-fatal degraded fallback.
type Client struct {
	addr      string
	rpc       veriledgerv1connect.VeriLedgerServiceClient
	logger    *slog.Logger
	connected atomic.Bool
}

// NewClient constructs a ConnectRPC gRPC h2c client targeting addr (e.g. 127.0.0.1:50051).
func NewClient(addr string, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	c := &Client{
		addr:   strings.TrimSpace(addr),
		logger: logger,
	}
	if c.addr == "" {
		return c
	}

	baseURL := c.addr
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "http://" + baseURL
	}

	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	httpClient := &http.Client{
		Transport: traceparentRoundTripper{
			base: &http.Transport{
				Protocols: &p,
			},
		},
		Timeout: 1500 * time.Millisecond,
	}
	transport := connecthttp.NewTransport(httpClient, baseURL, connecthttp.WithGRPC())
	c.rpc = veriledgerv1connect.NewVeriLedgerServiceClient(connect.NewClient(transport))
	return c
}

// IsConnected returns whether the last VeriLedger probe or call succeeded.
func (c *Client) IsConnected() bool {
	if c == nil {
		return false
	}
	return c.connected.Load()
}

// RecordJournalEntry sends a post-commit double-entry journal record; degraded failures never fail ActGuard.
func (c *Client) RecordJournalEntry(ctx context.Context, req *veriledgerv1.RecordJournalEntryRequest) (*veriledgerv1.RecordJournalEntryResponse, bool) {
	if c == nil || c.rpc == nil || req == nil {
		return nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if tc, ok := otel.TraceContextFrom(ctx); !ok || !otel.IsValidTraceID(strings.ToLower(strings.TrimSpace(tc.TraceID))) {
		if reqTrace := strings.ToLower(strings.TrimSpace(req.GetTraceId())); otel.IsValidTraceID(reqTrace) {
			ctx = otel.WithTraceContext(ctx, otel.TraceContext{TraceID: reqTrace, SpanID: otel.NewSpanID()})
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	resp, err := c.rpc.RecordJournalEntry(callCtx, req)
	if err != nil {
		c.connected.Store(false)
		if c.logger != nil {
			c.logger.Warn("veriledger degraded: journal entry skipped", "addr", c.addr, "action_id", req.GetActionId(), "err", err)
		}
		return nil, false
	}
	c.connected.Store(true)
	return resp, true
}

// VerifyIntegrity queries VeriLedger for action balance integrity; degraded failures return (nil, false).
func (c *Client) VerifyIntegrity(ctx context.Context, actionID string) (*veriledgerv1.VerifyIntegrityResponse, bool) {
	if c == nil || c.rpc == nil {
		return nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	resp, err := c.rpc.VerifyIntegrity(callCtx, &veriledgerv1.VerifyIntegrityRequest{ActionId: actionID})
	if err != nil {
		c.connected.Store(false)
		if c.logger != nil {
			c.logger.Warn("veriledger degraded: integrity check unavailable", "addr", c.addr, "action_id", actionID, "err", err)
		}
		return nil, false
	}
	c.connected.Store(true)
	return resp, true
}
