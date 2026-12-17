package benchmarks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/store"
	"github.com/JPili/actguard/internal/webhook"
)

func BenchmarkMemStoreSubmitIdempotentNew(b *testing.B) {
	st := store.NewMemStore()
	ctx := context.Background()
	payload := json.RawMessage(`{"charge_id":"ch_bench","amount_cents":2500}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%4096 == 0 {
			b.StopTimer()
			st = store.NewMemStore()
			b.StartTimer()
		}
		_, _, err := st.SubmitAction(ctx, store.SubmitActionInput{
			IdempotencyKey:  fmt.Sprintf("bench-new-%d", i),
			TenantID:        "bench",
			ActionType:      "stripe.refund",
			TargetResource:  "ch_bench",
			PayloadJSON:     payload,
			AmountCents:     2500,
			Currency:        "USD",
			RequireApproval: true,
			RiskTier:        store.RiskWriteApprovalRequired,
			RequesterID:     "bench-operator",
			TraceID:         "0123456789abcdef0123456789abcdef",
		})
		if err != nil {
			b.Fatalf("SubmitAction failed: %v", err)
		}
	}
}

func BenchmarkMemStoreSubmitIdempotentDuplicateParallel(b *testing.B) {
	st := store.NewMemStore()
	ctx := context.Background()
	payload := json.RawMessage(`{"charge_id":"ch_bench_dup","amount_cents":2500}`)

	_, _, err := st.SubmitAction(ctx, store.SubmitActionInput{
		IdempotencyKey:  "bench-shared-key",
		TenantID:        "bench",
		ActionType:      "stripe.refund",
		TargetResource:  "ch_bench_dup",
		PayloadJSON:     payload,
		AmountCents:     2500,
		Currency:        "USD",
		RequireApproval: true,
		RiskTier:        store.RiskWriteApprovalRequired,
		RequesterID:     "bench-operator",
		TraceID:         "0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		b.Fatalf("seed SubmitAction failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, dedup, err := st.SubmitAction(ctx, store.SubmitActionInput{
				IdempotencyKey:  "bench-shared-key",
				TenantID:        "bench",
				ActionType:      "stripe.refund",
				TargetResource:  "ch_bench_dup",
				PayloadJSON:     payload,
				AmountCents:     2500,
				Currency:        "USD",
				RequireApproval: true,
				RiskTier:        store.RiskWriteApprovalRequired,
				RequesterID:     "bench-operator",
				TraceID:         "0123456789abcdef0123456789abcdef",
			})
			if err != nil || !dedup {
				b.Fatalf("expected deduplicated hit, got dedup=%v err=%v", dedup, err)
			}
		}
	})
}

func BenchmarkMemStoreLeaseClaimComplete(b *testing.B) {
	st := store.NewMemStore()
	ctx := context.Background()
	payload := json.RawMessage(`{"order_id":"ord_bench"}`)
	delta := json.RawMessage(`{"compensating_action":"restore_order"}`)
	var seq atomic.Int64

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%4096 == 0 {
			b.StopTimer()
			st = store.NewMemStore()
			b.StartTimer()
		}
		n := seq.Add(1)
		act, _, err := st.SubmitAction(ctx, store.SubmitActionInput{
			IdempotencyKey:  fmt.Sprintf("bench-cycle-%d", n),
			TenantID:        "bench",
			ActionType:      "orders.cancel",
			TargetResource:  "ord_bench",
			PayloadJSON:     payload,
			AmountCents:     0,
			Currency:        "USD",
			RequireApproval: true,
			RiskTier:        store.RiskWriteApprovalRequired,
			RequesterID:     "bench-operator",
			TraceID:         "0123456789abcdef0123456789abcdef",
		})
		if err != nil {
			b.Fatalf("SubmitAction: %v", err)
		}
		if _, err := st.ApproveAction(ctx, act.ID, "bench-approver", "ok", act.TraceID); err != nil {
			b.Fatalf("ApproveAction: %v", err)
		}
		claimed, err := st.ClaimActionByID(ctx, act.ID, "bench-worker", 30*time.Second)
		if err != nil {
			b.Fatalf("ClaimActionByID: %v", err)
		}
		if _, err := st.CompleteAction(ctx, store.CompleteInput{
			ActionID:          claimed.ID,
			LeaseOwner:        "bench-worker",
			AttemptCount:      claimed.AttemptCount,
			ExternalRefID:     "ext_bench",
			RollbackDeltaJSON: delta,
			ActorID:           "bench-worker",
			TraceID:           act.TraceID,
		}); err != nil {
			b.Fatalf("CompleteAction: %v", err)
		}
	}
}

func BenchmarkStripeVerifySignature(b *testing.B) {
	secret := "whsec_test_benchmark_secret"
	now := time.Unix(1734400000, 0).UTC()
	body := []byte(`{"id":"evt_bench_1","type":"charge.refunded","data":{"object":{"id":"ch_bench_1","amount":2500,"currency":"usd"}}}`)
	sig := webhook.ComputeSignature(body, secret, now.Unix())

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := webhook.VerifySignature(body, sig, secret, now); err != nil {
			b.Fatalf("VerifySignature failed: %v", err)
		}
	}
}

func BenchmarkStripeWebhookServeHTTPDuplicate(b *testing.B) {
	st := store.NewMemStore()
	secret := "whsec_test_benchmark_secret"
	now := time.Unix(1734400000, 0).UTC()
	h := webhook.NewHandler(secret, st, nil, "bench-webhook")
	h.NowFunc = func() time.Time { return now }

	body := []byte(`{"id":"evt_bench_dup","type":"charge.refunded","data":{"object":{"id":"ch_bench_dup","amount":2500,"currency":"usd"}}}`)
	sig := webhook.ComputeSignature(body, secret, now.Unix())

	// Seed initial delivery
	seedReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	seedReq.Header.Set("Stripe-Signature", sig)
	seedRec := httptest.NewRecorder()
	h.ServeHTTP(seedRec, seedReq)
	if seedRec.Code != http.StatusOK {
		b.Fatalf("seed webhook status=%d", seedRec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
		req.Header.Set("Stripe-Signature", sig)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("ServeHTTP status=%d", rec.Code)
		}
	}
}

func BenchmarkMCPNormalizeToolNameClean(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		norm, smuggled := mcp.NormalizeToolName("orders.lookup")
		if smuggled || norm != "orders.lookup" {
			b.Fatalf("unexpected result norm=%q smuggled=%v", norm, smuggled)
		}
	}
}

func BenchmarkMCPNormalizeToolNameSmuggled(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, smuggled := mcp.NormalizeToolName("refund\u200Ball")
		if !smuggled {
			b.Fatal("expected smuggling detection")
		}
	}
}

func BenchmarkMCPHandleRPCReadAuto(b *testing.B) {
	st := store.NewMemStore()
	srv := mcp.NewServer(st, nil, "bench-mcp", 30*time.Second)
	ctx := context.Background()
	req := mcp.Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"orders.lookup","arguments":{"order_id":"ord_bench","idempotency_key":"mcp-bench-read"}}`),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := srv.HandleRPC(ctx, req, "bench-mcp-actor")
		if resp.Error != nil {
			b.Fatalf("HandleRPC error: %+v", resp.Error)
		}
	}
}
