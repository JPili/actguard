package otel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type memSink struct {
	mu    sync.Mutex
	spans []Span
}

func (m *memSink) InsertOtelSpans(_ context.Context, spans []Span) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spans = append(m.spans, spans...)
	return nil
}

func (m *memSink) snapshot() []Span {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Span, len(m.spans))
	copy(out, m.spans)
	return out
}

func TestMandatoryRedactionKeysAndSubstrings(t *testing.T) {
	attrs := map[string]any{
		"Authorization":       "Bearer super-secret-jwt-123",
		"X-Origin-Secret":     "my-origin-secret",
		"Stripe-Signature":    "t=123,v1=deadbeef",
		"Cookie":              "session=abc",
		"Set-Cookie":          "session=xyz; HttpOnly",
		"X-Api-Key":           "api-key-999",
		"Proxy-Authorization": "Basic dXNlcjpwYXNz",
		"X-Auth-Token":        "tok-123",
		"webhook_secret":      "using whsec_test_secret_abc here",
		"stripe_key":          "sk_test_51abc sk_live_51xyz",
		"bearer_inline":       "header Bearer jwt_body_here",
		"db_url":              "postgres://user:pass@db.example.com:5432/actguard",
		"db_url_alt":          "postgresql://user:pass@db.example.com:5432/actguard",
		"safe_field":          "orders.lookup",
	}

	redacted := RedactAttributes(attrs)
	for _, key := range []string{
		"Authorization", "X-Origin-Secret", "Stripe-Signature",
		"Cookie", "Set-Cookie", "X-Api-Key", "Proxy-Authorization", "X-Auth-Token",
	} {
		if redacted[key] != RedactedValue {
			t.Fatalf("expected key %q to be redacted, got %v", key, redacted[key])
		}
	}

	rawJSON, _ := json.Marshal(redacted)
	s := string(rawJSON)
	for _, forbidden := range []string{
		"super-secret-jwt-123",
		"my-origin-secret",
		"deadbeef",
		"whsec_",
		"sk_test_",
		"sk_live_",
		"Bearer ",
		"jwt_body_here",
		"postgres://",
		"postgresql://",
		"pass@db.example.com",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("redacted output leaked forbidden substring %q: %s", forbidden, s)
		}
	}
	if redacted["safe_field"] != "orders.lookup" {
		t.Fatalf("expected safe_field preserved, got %v", redacted["safe_field"])
	}
}

func TestBoundedNonBlockingAndDualExport(t *testing.T) {
	var otlpHits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otlpHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := &memSink{}
	exp := NewExporter(Config{
		ServiceName:  "actguard-test",
		OTLPEndpoint: srv.URL,
		OTLPHeaders:  map[string]string{"Authorization": "Basic test"},
		FlushEvery:   50 * time.Millisecond,
		Sink:         sink,
	})
	exp.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = exp.Close(ctx)
	}()

	exp.Record(Span{
		Name:       "action.submit",
		Attributes: map[string]any{"x-origin-secret": "topsecret", "action_type": "stripe.refund"},
	})
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatalf("flush error: %v", err)
	}

	spans := sink.snapshot()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span in sink, got %d", len(spans))
	}
	if spans[0].Attributes["x-origin-secret"] != RedactedValue {
		t.Fatalf("expected x-origin-secret redacted, got %v", spans[0].Attributes["x-origin-secret"])
	}
	mu.Lock()
	hits := otlpHits
	mu.Unlock()
	if hits == 0 {
		t.Fatal("expected OTLP/HTTP export request")
	}
}

func TestNonBlockingDropsWhenFullAndUnreachableTempoDoesNotStall(t *testing.T) {
	exp := NewExporter(Config{
		ServiceName:  "actguard-test",
		OTLPEndpoint: "http://127.0.0.1:1", // closed port
		HTTPTimeout:  100 * time.Millisecond,
	})
	// Not started: fill channel beyond ChannelCapacity without blocking.
	start := time.Now()
	for i := 0; i < ChannelCapacity+100; i++ {
		exp.Record(Span{Name: "flood"})
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("Record blocked on full channel")
	}
	if exp.DroppedCount() != 100 {
		t.Fatalf("expected 100 dropped spans, got %d", exp.DroppedCount())
	}
}

func TestW3CTraceparentFormatAndParse(t *testing.T) {
	const (
		traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		spanID  = "00f067aa0ba902b7"
	)
	ctx := WithTraceContext(context.Background(), TraceContext{TraceID: traceID, SpanID: spanID})
	tp := FormatTraceparent(ctx)
	want := "00-" + traceID + "-" + spanID + "-01"
	if tp != want {
		t.Fatalf("expected %q, got %q", want, tp)
	}

	parsed, ok := ParseTraceparent(tp)
	if !ok || parsed.TraceID != traceID || parsed.SpanID != spanID {
		t.Fatalf("unexpected ParseTraceparent result: ok=%v parsed=%+v", ok, parsed)
	}

	// Reject all-zero IDs and version ff.
	for _, bad := range []string{
		"",
		"ff-" + traceID + "-" + spanID + "-01",
		"00-00000000000000000000000000000000-" + spanID + "-01",
		"00-" + traceID + "-0000000000000000-01",
		"not-a-traceparent",
	} {
		if _, ok := ParseTraceparent(bad); ok {
			t.Fatalf("expected ParseTraceparent(%q) to fail", bad)
		}
	}
}
