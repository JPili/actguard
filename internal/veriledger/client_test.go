package veriledger

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	veriledgerv1 "github.com/JPili/actguard/gen/go/veriledger/v1"
	"github.com/JPili/actguard/gen/go/veriledger/v1/veriledgerv1connect"
	"github.com/JPili/actguard/internal/otel"
)

type mockVeriLedger struct{}

func (mockVeriLedger) RecordJournalEntry(_ context.Context, req *veriledgerv1.RecordJournalEntryRequest) (*veriledgerv1.RecordJournalEntryResponse, error) {
	return &veriledgerv1.RecordJournalEntryResponse{
		EntryId:         "je-" + req.GetActionId(),
		Committed:       true,
		BalanceChecksum: "sha256:balanced",
	}, nil
}

func (mockVeriLedger) VerifyIntegrity(_ context.Context, req *veriledgerv1.VerifyIntegrityRequest) (*veriledgerv1.VerifyIntegrityResponse, error) {
	return &veriledgerv1.VerifyIntegrityResponse{
		Balanced:   true,
		EntryCount: 2,
	}, nil
}

func TestVeriLedgerH2CClientAndDegradedFallback(t *testing.T) {
	// 1. Nil client, nil request, and unreachable address degrade non-fatally with zero panics.
	var nilClient *Client
	if _, ok := nilClient.RecordJournalEntry(context.Background(), nil); ok {
		t.Fatal("expected false on nil client")
	}
	if _, ok := nilClient.VerifyIntegrity(context.Background(), "a1"); ok {
		t.Fatal("expected false on nil client VerifyIntegrity")
	}
	quietLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	degraded := NewClient("127.0.0.1:1", quietLogger)
	if _, ok := degraded.RecordJournalEntry(context.Background(), nil); ok {
		t.Fatal("expected false on nil request")
	}
	if _, ok := degraded.RecordJournalEntry(context.Background(), &veriledgerv1.RecordJournalEntryRequest{ActionId: "a1"}); ok {
		t.Fatal("expected false when VeriLedger is unreachable")
	}
	if degraded.IsConnected() {
		t.Fatal("expected IsConnected=false")
	}

	// 2. Live h2c gRPC server responds cleanly and receives W3C traceparent header.
	var (
		mu             sync.Mutex
		seenTraceparts []string
	)
	mux := http.NewServeMux()
	srv := connect.NewServer()
	veriledgerv1connect.RegisterVeriLedgerServiceHandler(srv, mockVeriLedger{})
	connecthttp.Mount(mux, srv)

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenTraceparts = append(seenTraceparts, r.Header.Get("Traceparent"))
		mu.Unlock()
		mux.ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	httpSrv := &http.Server{Handler: wrapped, Protocols: &p}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	const (
		wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		wantSpanID  = "00f067aa0ba902b7"
	)
	tracedCtx := otel.WithTraceContext(context.Background(), otel.TraceContext{
		TraceID: wantTraceID,
		SpanID:  wantSpanID,
	})

	client := NewClient(ln.Addr().String(), quietLogger)
	resp, ok := client.RecordJournalEntry(tracedCtx, &veriledgerv1.RecordJournalEntryRequest{
		IdempotencyKey: "k1",
		ActionId:       "act-1",
		AccountDebit:   "cash",
		AccountCredit:  "refunds",
		AmountCents:    500,
		Currency:       "USD",
		TraceId:        wantTraceID,
	})
	if !ok || !resp.GetCommitted() || resp.GetEntryId() != "je-act-1" {
		t.Fatalf("expected committed h2c gRPC response, got ok=%v resp=%+v", ok, resp)
	}
	if !client.IsConnected() {
		t.Fatal("expected IsConnected=true after successful h2c gRPC call")
	}

	verResp, ok := client.VerifyIntegrity(tracedCtx, "act-1")
	if !ok || !verResp.GetBalanced() || verResp.GetEntryCount() != 2 {
		t.Fatalf("unexpected verify response: ok=%v resp=%+v", ok, verResp)
	}

	mu.Lock()
	defer mu.Unlock()
	wantTP := "00-" + wantTraceID + "-" + wantSpanID + "-01"
	if len(seenTraceparts) != 2 || seenTraceparts[0] != wantTP || seenTraceparts[1] != wantTP {
		t.Fatalf("expected W3C traceparent %q on both h2c gRPC calls, got %v", wantTP, seenTraceparts)
	}
}
