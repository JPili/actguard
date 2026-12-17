package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/store"
)

func TestStripeWebhookSecurityAndIdempotency(t *testing.T) {
	st := store.NewMemStore()
	now := time.Unix(1734400000, 0).UTC()
	secret := "whsec_test_stripe_secret"

	h := NewHandler(secret, st, nil, "worker-1")
	h.NowFunc = func() time.Time { return now }

	body := []byte(`{"id":"evt_1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":4200,"currency":"usd"}}}`)

	// 1. Forged signature -> 401 and 0 actions created.
	reqForged := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	reqForged.Header.Set("Stripe-Signature", "t=1734400000,v1="+strings.Repeat("0", 64))
	recForged := httptest.NewRecorder()
	h.ServeHTTP(recForged, reqForged)
	if recForged.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for forged HMAC, got %d", recForged.Code)
	}

	// 2. Duplicate t= tag -> 401.
	sigValid := ComputeSignature(body, secret, now.Unix())
	reqDupT := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	reqDupT.Header.Set("Stripe-Signature", sigValid+",t=1734400001")
	recDupT := httptest.NewRecorder()
	h.ServeHTTP(recDupT, reqDupT)
	if recDupT.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for duplicate t= tag, got %d", recDupT.Code)
	}

	// 3. Expired timestamp (>300s) with valid HMAC -> 401.
	expiredTs := now.Add(-301 * time.Second).Unix()
	reqExpired := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	reqExpired.Header.Set("Stripe-Signature", ComputeSignature(body, secret, expiredTs))
	recExpired := httptest.NewRecorder()
	h.ServeHTTP(recExpired, reqExpired)
	if recExpired.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired timestamp, got %d", recExpired.Code)
	}

	// Verify 0 DB inserts happened across all 401s.
	snap0, _ := st.GetSnapshot(context.Background(), 50)
	if snap0.Metrics.TotalActions != 0 {
		t.Fatalf("expected 0 actions after 401 rejections, got %d", snap0.Metrics.TotalActions)
	}

	// 4. Float amount rejected -> 400.
	floatBody := []byte(`{"id":"evt_float","type":"charge.refunded","data":{"object":{"id":"ch_2","amount":12.34,"currency":"usd"}}}`)
	reqFloat := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(floatBody))
	reqFloat.Header.Set("Stripe-Signature", ComputeSignature(floatBody, secret, now.Unix()))
	recFloat := httptest.NewRecorder()
	h.ServeHTTP(recFloat, reqFloat)
	if recFloat.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for float amount, got %d", recFloat.Code)
	}

	// 5. Oversized payload > 65536 B -> 413.
	bigBody := bytes.Repeat([]byte("a"), MaxStripeBodyBytes+1)
	reqBig := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(bigBody))
	reqBig.Header.Set("Stripe-Signature", ComputeSignature(bigBody, secret, now.Unix()))
	recBig := httptest.NewRecorder()
	h.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", recBig.Code)
	}

	// 6. Valid webhook accepted -> 200 ACCEPTED.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	reqOK.Header.Set("Stripe-Signature", sigValid)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var out1 map[string]any
	_ = json.Unmarshal(recOK.Body.Bytes(), &out1)
	if out1["disposition"] != store.WebhookAccepted {
		t.Fatalf("expected ACCEPTED, got %v", out1["disposition"])
	}

	// 7. Identical replay -> 200 DUPLICATE.
	reqReplay := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(body))
	reqReplay.Header.Set("Stripe-Signature", sigValid)
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusOK {
		t.Fatalf("expected 200 on duplicate replay, got %d", recReplay.Code)
	}
	var out2 map[string]any
	_ = json.Unmarshal(recReplay.Body.Bytes(), &out2)
	if out2["disposition"] != store.WebhookDuplicate {
		t.Fatalf("expected DUPLICATE, got %v", out2["disposition"])
	}

	// 8. Same event_id with tampered payload -> 409 idempotency_payload_mismatch.
	tampered := []byte(`{"id":"evt_1","type":"charge.refunded","data":{"object":{"id":"ch_1","amount":9999,"currency":"usd"}}}`)
	reqTamper := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", bytes.NewReader(tampered))
	reqTamper.Header.Set("Stripe-Signature", ComputeSignature(tampered, secret, now.Unix()))
	recTamper := httptest.NewRecorder()
	h.ServeHTTP(recTamper, reqTamper)
	if recTamper.Code != http.StatusConflict {
		t.Fatalf("expected 409 payload mismatch, got %d: %s", recTamper.Code, recTamper.Body.String())
	}
}

func TestStripeWebhookFailClosedWhenUnconfigured(t *testing.T) {
	h := NewHandler("", store.NewMemStore(), nil, "worker-1")
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/stripe", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when secret unset, got %d", rec.Code)
	}
}
