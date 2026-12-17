package veriledger

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	veriledgerv1 "github.com/JPili/actguard/gen/go/veriledger/v1"
	"github.com/JPili/actguard/gen/go/veriledger/v1/veriledgerv1connect"
	"golang.org/x/net/http2"
)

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

	h2cTransport := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, dialAddr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dialAddr)
		},
	}
	httpClient := &http.Client{
		Transport: h2cTransport,
		Timeout:   1500 * time.Millisecond,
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
	if c == nil || c.rpc == nil {
		return nil, false
	}
	callCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	resp, err := c.rpc.RecordJournalEntry(callCtx, req)
	if err != nil {
		c.connected.Store(false)
		c.logger.Warn("veriledger degraded: journal entry skipped", "addr", c.addr, "action_id", req.GetActionId(), "err", err)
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
	callCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	resp, err := c.rpc.VerifyIntegrity(callCtx, &veriledgerv1.VerifyIntegrityRequest{ActionId: actionID})
	if err != nil {
		c.connected.Store(false)
		c.logger.Warn("veriledger degraded: integrity check unavailable", "addr", c.addr, "action_id", actionID, "err", err)
		return nil, false
	}
	c.connected.Store(true)
	return resp, true
}
