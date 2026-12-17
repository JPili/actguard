package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/JPili/actguard/internal/otel"
	"github.com/JPili/actguard/internal/store"
)

const (
	MaxStripeBodyBytes = 65536
	TimestampTolerance = 300 * time.Second
)

// Handler handles Stripe webhook ingestion with raw-body HMAC-SHA256 verification and replay protection.
type Handler struct {
	Secret   string
	Store    store.Store
	OTel     *otel.Exporter
	WorkerID string
	NowFunc  func() time.Time
}

// NewHandler constructs a Stripe webhook HTTP handler.
func NewHandler(secret string, st store.Store, exp *otel.Exporter, workerID string) *Handler {
	return &Handler{
		Secret:   secret,
		Store:    st,
		OTel:     exp,
		WorkerID: workerID,
		NowFunc:  time.Now,
	}
}

func (h *Handler) now() time.Time {
	if h.NowFunc != nil {
		return h.NowFunc()
	}
	return time.Now()
}

// ParseStripeSignature parses and validates the Stripe-Signature header (`t=<unix>,v1=<hex>,...`).
func ParseStripeSignature(header string) (int64, [][]byte, error) {
	if strings.TrimSpace(header) == "" {
		return 0, nil, errors.New("missing Stripe-Signature header")
	}
	var timestamp int64
	seenTimestamp := false
	var v1Sigs [][]byte

	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return 0, nil, errors.New("malformed Stripe-Signature component")
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if seenTimestamp {
				return 0, nil, errors.New("duplicate timestamp tag in Stripe-Signature")
			}
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ts <= 0 {
				return 0, nil, errors.New("invalid timestamp in Stripe-Signature")
			}
			timestamp = ts
			seenTimestamp = true
		case "v1":
			if len(v) != 64 {
				return 0, nil, errors.New("invalid v1 signature length")
			}
			decoded, err := hex.DecodeString(v)
			if err != nil || len(decoded) != 32 {
				return 0, nil, errors.New("invalid v1 hex signature")
			}
			v1Sigs = append(v1Sigs, decoded)
		}
	}

	if !seenTimestamp || len(v1Sigs) == 0 {
		return 0, nil, errors.New("missing t or v1 in Stripe-Signature")
	}
	return timestamp, v1Sigs, nil
}

// VerifySignature verifies constant-time HMAC-SHA256 BEFORE checking the ±300s timestamp window.
func VerifySignature(rawBody []byte, sigHeader, secret string, now time.Time) (time.Time, error) {
	ts, v1Sigs, err := ParseStripeSignature(sigHeader)
	if err != nil {
		return time.Time{}, err
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := mac.Sum(nil)

	matched := 0
	for _, sig := range v1Sigs {
		if hmac.Equal(sig, expected) {
			matched = 1
		}
	}
	if matched != 1 {
		return time.Time{}, errors.New("invalid Stripe-Signature HMAC")
	}

	sigTime := time.Unix(ts, 0).UTC()
	diff := now.UTC().Sub(sigTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > TimestampTolerance {
		return time.Time{}, errors.New("Stripe-Signature timestamp outside tolerance")
	}
	return sigTime, nil
}

// ComputeSignature builds a valid Stripe-Signature header value (primarily for tests & chaos probes).
func ComputeSignature(rawBody []byte, secret string, ts int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

// ServeHTTP handles POST /api/webhooks/stripe.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Secret == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "stripe_webhook_unconfigured"})
		return
	}

	ctx, endSpan := h.OTel.StartSpan(r.Context(), "webhook.stripe", map[string]any{
		"http.method": r.Method,
		"http.route":  "/api/webhooks/stripe",
	})
	status := "OK"
	defer func() {
		endSpan(status, nil)
	}()

	// 1. Read exact raw bytes (max 65536 B) BEFORE any JSON parsing.
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, MaxStripeBodyBytes+1))
	if err != nil {
		status = "ERROR"
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_body"})
		return
	}
	if len(rawBody) > MaxStripeBodyBytes {
		status = "ERROR"
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
		return
	}
	if !utf8.Valid(rawBody) {
		status = "ERROR"
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_utf8"})
		return
	}

	// 2-4. Parse Stripe-Signature, constant-time HMAC BEFORE ±300s timestamp check; 0 DB writes on 401.
	sigTime, err := VerifySignature(rawBody, r.Header.Get("Stripe-Signature"), h.Secret, h.now())
	if err != nil {
		status = "ERROR"
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}

	// 5. Strict JSON decode with UseNumber and integer-cent validation.
	evt, err := decodeStrictStripeEvent(rawBody)
	if err != nil {
		status = "ERROR"
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// 6. Compute payload_sha256 and record idempotently.
	sum := sha256.Sum256(rawBody)
	payloadSHA := hex.EncodeToString(sum[:])

	traceID := otel.EnsureTraceID(ctx)
	res, err := h.Store.RecordWebhookEvent(ctx, store.WebhookEventInput{
		Provider:           "stripe",
		EventID:            evt.ID,
		EventType:          evt.Type,
		SignatureTimestamp: sigTime,
		PayloadSHA256:      payloadSHA,
		PayloadJSON:        json.RawMessage(rawBody),
		ActionInput: &store.SubmitActionInput{
			IdempotencyKey:  "stripe:" + evt.ID,
			TenantID:        "sandbox",
			ActionType:      evt.Type,
			TargetResource:  evt.TargetResource,
			PayloadJSON:     json.RawMessage(rawBody),
			AmountCents:     evt.AmountCents,
			Currency:        evt.Currency,
			RequireApproval: false,
			RiskTier:        store.RiskReadAuto,
			RequesterID:     "stripe-webhook",
			TraceID:         traceID,
			StartInFlight:   false,
			LeaseOwner:      h.WorkerID,
		},
	})
	if err != nil {
		status = "ERROR"
		if errors.Is(err, store.ErrPayloadMismatch) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": store.ErrPayloadMismatch.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "webhook_persistence_failed"})
		return
	}

	if res.Disposition == store.WebhookDuplicate {
		writeJSON(w, http.StatusOK, map[string]any{
			"disposition": store.WebhookDuplicate,
			"action":      res.Action,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"disposition": store.WebhookAccepted,
		"action":      res.Action,
	})
}

type parsedStripeEvent struct {
	ID             string
	Type           string
	TargetResource string
	AmountCents    int64
	Currency       string
}

func decodeStrictStripeEvent(raw []byte) (parsedStripeEvent, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return parsedStripeEvent{}, errors.New("invalid json payload")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return parsedStripeEvent{}, errors.New("trailing data after json payload")
	}

	id, _ := doc["id"].(string)
	evtType, _ := doc["type"].(string)
	if strings.TrimSpace(id) == "" || strings.TrimSpace(evtType) == "" {
		return parsedStripeEvent{}, errors.New("missing event id or type")
	}

	target := id
	currency := "USD"
	var amountCents int64

	if dataMap, ok := doc["data"].(map[string]any); ok {
		if obj, ok := dataMap["object"].(map[string]any); ok {
			if objID, ok := obj["id"].(string); ok && objID != "" {
				target = objID
			}
			if cur, ok := obj["currency"].(string); ok && cur != "" {
				currency = strings.ToUpper(cur)
			}
			if rawAmt, exists := obj["amount"]; exists {
				amt, err := parseStrictIntCents(rawAmt)
				if err != nil {
					return parsedStripeEvent{}, err
				}
				amountCents = amt
			} else if rawAmt, exists := obj["amount_cents"]; exists {
				amt, err := parseStrictIntCents(rawAmt)
				if err != nil {
					return parsedStripeEvent{}, err
				}
				amountCents = amt
			}
		}
	} else {
		if rawAmt, exists := doc["amount"]; exists {
			amt, err := parseStrictIntCents(rawAmt)
			if err != nil {
				return parsedStripeEvent{}, err
			}
			amountCents = amt
		} else if rawAmt, exists := doc["amount_cents"]; exists {
			amt, err := parseStrictIntCents(rawAmt)
			if err != nil {
				return parsedStripeEvent{}, err
			}
			amountCents = amt
		}
	}

	return parsedStripeEvent{
		ID:             id,
		Type:           evtType,
		TargetResource: target,
		AmountCents:    amountCents,
		Currency:       currency,
	}, nil
}

func parseStrictIntCents(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("amount must be an integer cent value")
	}
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return 0, errors.New("amount must be an exact integer without decimals or exponent")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("amount must be a non-negative integer")
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
