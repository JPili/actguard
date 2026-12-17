package otel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ChannelCapacity = 1024
	FlushBatchSize  = 32
	FlushInterval   = 500 * time.Millisecond
	OTLPHTTPTimeout = 2 * time.Second
	RedactedValue   = "[REDACTED]"
)

var redactedHeaderKeys = map[string]struct{}{
	"authorization":       {},
	"x-origin-secret":     {},
	"stripe-signature":    {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"proxy-authorization": {},
	"x-auth-token":        {},
}

var sensitivePrefixes = []string{
	"whsec_",
	"sk_test_",
	"sk_live_",
	"Bearer ",
	"bearer ",
	"postgres://",
	"postgresql://",
}

// Span represents an ActGuard trace span ready for OTLP/HTTP export and PostgreSQL ring-buffer storage.
type Span struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id"`
	Name         string         `json:"name"`
	ServiceName  string         `json:"service_name"`
	StatusCode   string         `json:"status_code"`
	Attributes   map[string]any `json:"attributes"`
	StartTimeNs  int64          `json:"start_time_ns"`
	DurationNs   int64          `json:"duration_ns"`
}

// SpanSink persists batches of redacted spans (e.g. into PostgreSQL otel_spans).
type SpanSink interface {
	InsertOtelSpans(ctx context.Context, spans []Span) error
}

// Config configures the dual pure-HTTP OTLP + database span exporter.
type Config struct {
	ServiceName  string
	OTLPEndpoint string
	OTLPHeaders  map[string]string
	HTTPTimeout  time.Duration
	FlushEvery   time.Duration
	Sink         SpanSink
	HTTPClient   *http.Client
}

// Exporter exports spans asynchronously via a bounded non-blocking channel.
type Exporter struct {
	cfg        Config
	ch         chan Span
	dropped    atomic.Int64
	httpClient *http.Client

	mu       sync.Mutex
	started  bool
	stopped  bool
	stopCh   chan struct{}
	doneCh   chan struct{}
	flushReq chan chan error
}

// NewExporter creates a bounded non-blocking dual OTel exporter.
func NewExporter(cfg Config) *Exporter {
	if cfg.ServiceName == "" {
		cfg.ServiceName = "actguard"
	}
	if cfg.HTTPTimeout <= 0 || cfg.HTTPTimeout > OTLPHTTPTimeout {
		cfg.HTTPTimeout = OTLPHTTPTimeout
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = FlushInterval
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.HTTPTimeout}
	}
	return &Exporter{
		cfg:        cfg,
		ch:         make(chan Span, ChannelCapacity),
		httpClient: client,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
		flushReq:   make(chan chan error, 8),
	}
}

// Start launches the background batching worker. Safe to call once.
func (e *Exporter) Start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return
	}
	e.started = true
	go e.run()
}

// Record redacts sensitive keys/substrings and enqueues the span without blocking.
func (e *Exporter) Record(span Span) {
	if span.ServiceName == "" {
		span.ServiceName = e.cfg.ServiceName
	}
	if span.StatusCode == "" {
		span.StatusCode = "OK"
	}
	if span.TraceID == "" {
		span.TraceID = NewTraceID()
	}
	if span.SpanID == "" {
		span.SpanID = NewSpanID()
	}
	if span.StartTimeNs == 0 {
		span.StartTimeNs = time.Now().UTC().UnixNano()
	}
	if span.DurationNs < 0 {
		span.DurationNs = 0
	}
	span.Name = ScrubString(span.Name)
	span.Attributes = RedactAttributes(span.Attributes)

	select {
	case e.ch <- span:
	default:
		e.dropped.Add(1)
	}
}

// DroppedCount returns the number of spans dropped due to channel saturation.
func (e *Exporter) DroppedCount() int64 {
	return e.dropped.Load()
}

// Flush forces an immediate flush of all currently buffered spans.
func (e *Exporter) Flush(ctx context.Context) error {
	e.mu.Lock()
	started := e.started
	stopped := e.stopped
	e.mu.Unlock()

	if !started || stopped {
		var batch []Span
		for {
			select {
			case s := <-e.ch:
				batch = append(batch, s)
			default:
				if len(batch) > 0 {
					return e.exportBatch(ctx, batch)
				}
				return nil
			}
		}
	}

	reply := make(chan error, 1)
	select {
	case e.flushReq <- reply:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops the background worker and flushes remaining spans.
func (e *Exporter) Close(ctx context.Context) error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return nil
	}
	e.stopped = true
	started := e.started
	close(e.stopCh)
	e.mu.Unlock()

	if started {
		select {
		case <-e.doneCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Drain any stragglers pushed concurrently.
	var rem []Span
	for {
		select {
		case s := <-e.ch:
			rem = append(rem, s)
		default:
			if len(rem) > 0 {
				return e.exportBatch(ctx, rem)
			}
			return nil
		}
	}
}

func (e *Exporter) run() {
	defer close(e.doneCh)
	ticker := time.NewTicker(e.cfg.FlushEvery)
	defer ticker.Stop()

	batch := make([]Span, 0, FlushBatchSize)
	flush := func(ctx context.Context) error {
		if len(batch) == 0 {
			return nil
		}
		toSend := make([]Span, len(batch))
		copy(toSend, batch)
		batch = batch[:0]
		return e.exportBatch(ctx, toSend)
	}

	drainAll := func() {
		for {
			select {
			case s := <-e.ch:
				batch = append(batch, s)
				if len(batch) >= FlushBatchSize {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					_ = flush(ctx)
					cancel()
				}
			default:
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = flush(ctx)
				cancel()
				return
			}
		}
	}

	for {
		select {
		case s := <-e.ch:
			batch = append(batch, s)
			if len(batch) >= FlushBatchSize {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = flush(ctx)
				cancel()
			}
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = flush(ctx)
			cancel()
		case reply := <-e.flushReq:
			for {
				select {
				case s := <-e.ch:
					batch = append(batch, s)
				default:
					goto drained
				}
			}
		drained:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := flush(ctx)
			cancel()
			reply <- err
		case <-e.stopCh:
			drainAll()
			return
		}
	}
}

func (e *Exporter) exportBatch(ctx context.Context, spans []Span) error {
	if len(spans) == 0 {
		return nil
	}
	var firstErr error
	if e.cfg.Sink != nil {
		if err := e.cfg.Sink.InsertOtelSpans(ctx, spans); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.cfg.OTLPEndpoint != "" {
		if err := e.sendOTLP(ctx, spans); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *Exporter) sendOTLP(ctx context.Context, spans []Span) error {
	endpoint := strings.TrimRight(e.cfg.OTLPEndpoint, "/")
	if !strings.HasSuffix(endpoint, "/v1/traces") {
		endpoint += "/v1/traces"
	}

	otlpSpans := make([]map[string]any, 0, len(spans))
	for _, s := range spans {
		attrs := make([]map[string]any, 0, len(s.Attributes))
		for k, v := range s.Attributes {
			attrs = append(attrs, map[string]any{
				"key":   k,
				"value": map[string]any{"stringValue": fmt.Sprint(v)},
			})
		}
		code := 1 // STATUS_CODE_OK
		if strings.EqualFold(s.StatusCode, "ERROR") {
			code = 2
		}
		otlpSpans = append(otlpSpans, map[string]any{
			"traceId":           s.TraceID,
			"spanId":            s.SpanID,
			"parentSpanId":      s.ParentSpanID,
			"name":              s.Name,
			"kind":              1,
			"startTimeUnixNano": strconv.FormatInt(s.StartTimeNs, 10),
			"endTimeUnixNano":   strconv.FormatInt(s.StartTimeNs+s.DurationNs, 10),
			"attributes":        attrs,
			"status":            map[string]any{"code": code},
		})
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{
							"key":   "service.name",
							"value": map[string]any{"stringValue": e.cfg.ServiceName},
						},
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": "actguard"},
						"spans": otlpSpans,
					},
				},
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, e.cfg.HTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.cfg.OTLPHeaders {
		req.Header.Set(k, v)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("otlp export status %d", resp.StatusCode)
	}
	return nil
}

// RedactAttributes deeply redacts sensitive header keys and secret substrings.
func RedactAttributes(attrs map[string]any) map[string]any {
	if len(attrs) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		if IsSensitiveKey(k) {
			out[k] = RedactedValue
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

// IsSensitiveKey checks case-insensitively against mandatory redacted header/attribute keys.
func IsSensitiveKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	if _, ok := redactedHeaderKeys[norm]; ok {
		return true
	}
	// Handle dotted OTel HTTP attribute names like http.request.header.authorization
	if strings.HasPrefix(norm, "http.request.header.") || strings.HasPrefix(norm, "http.response.header.") {
		parts := strings.Split(norm, ".")
		last := parts[len(parts)-1]
		if _, ok := redactedHeaderKeys[last]; ok {
			return true
		}
	}
	return false
}

func redactValue(v any) any {
	switch val := v.(type) {
	case string:
		return ScrubString(val)
	case map[string]any:
		return RedactAttributes(val)
	case []any:
		res := make([]any, len(val))
		for i, elem := range val {
			res[i] = redactValue(elem)
		}
		return res
	case []string:
		res := make([]string, len(val))
		for i, elem := range val {
			res[i] = ScrubString(elem)
		}
		return res
	default:
		return val
	}
}

// ScrubString replaces any sensitive secret/connection-string substring token with [REDACTED].
func ScrubString(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, prefix := range sensitivePrefixes {
		for {
			idx := strings.Index(out, prefix)
			if idx < 0 {
				break
			}
			end := idx + len(prefix)
			for end < len(out) {
				ch := out[end]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '"' || ch == '\'' || ch == ',' || ch == ';' {
					break
				}
				end++
			}
			out = out[:idx] + RedactedValue + out[end:]
		}
	}
	return out
}

type traceCtxKey struct{}

// TraceContext stores active trace/span propagation IDs in context.
type TraceContext struct {
	TraceID string
	SpanID  string
}

// WithTraceContext attaches trace/span IDs to a context.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

// TraceContextFrom extracts trace/span IDs from context.
func TraceContextFrom(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceCtxKey{}).(TraceContext)
	return tc, ok
}

// EnsureTraceID returns the context trace ID or generates a fresh 32-hex W3C trace ID.
func EnsureTraceID(ctx context.Context) string {
	if tc, ok := TraceContextFrom(ctx); ok && tc.TraceID != "" {
		return tc.TraceID
	}
	return NewTraceID()
}

// StartSpan begins a span linked to any parent span in ctx and returns an end callback.
func (e *Exporter) StartSpan(ctx context.Context, name string, attrs map[string]any) (context.Context, func(status string, extra map[string]any)) {
	var traceID, parentSpanID string
	if tc, ok := TraceContextFrom(ctx); ok {
		traceID = tc.TraceID
		parentSpanID = tc.SpanID
	}
	if traceID == "" {
		traceID = NewTraceID()
	}
	spanID := NewSpanID()
	start := time.Now().UTC().UnixNano()
	childCtx := WithTraceContext(ctx, TraceContext{TraceID: traceID, SpanID: spanID})

	return childCtx, func(status string, extra map[string]any) {
		if e == nil {
			return
		}
		merged := make(map[string]any, len(attrs)+len(extra))
		for k, v := range attrs {
			merged[k] = v
		}
		for k, v := range extra {
			merged[k] = v
		}
		if status == "" {
			status = "OK"
		}
		dur := time.Now().UTC().UnixNano() - start
		if dur < 0 {
			dur = 0
		}
		e.Record(Span{
			TraceID:      traceID,
			SpanID:       spanID,
			ParentSpanID: parentSpanID,
			Name:         name,
			StatusCode:   status,
			Attributes:   merged,
			StartTimeNs:  start,
			DurationNs:   dur,
		})
	}
}

// NewTraceID generates a 16-byte W3C trace ID (32 lowercase hex chars).
func NewTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// NewSpanID generates an 8-byte W3C span ID (16 lowercase hex chars).
func NewSpanID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// IsValidTraceID validates a 32-char lowercase hex W3C trace ID (non-zero).
func IsValidTraceID(id string) bool {
	return isValidNonZeroHex(id, 32)
}

// IsValidSpanID validates a 16-char lowercase hex W3C span ID (non-zero).
func IsValidSpanID(id string) bool {
	return isValidNonZeroHex(id, 16)
}

func isValidNonZeroHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

// FormatTraceparent formats a W3C Trace Context v00 traceparent header from ctx,
// synthesizing valid trace/span IDs when absent.
func FormatTraceparent(ctx context.Context) string {
	var traceID, spanID string
	if tc, ok := TraceContextFrom(ctx); ok {
		if candidate := strings.ToLower(strings.TrimSpace(tc.TraceID)); IsValidTraceID(candidate) {
			traceID = candidate
		}
		if candidate := strings.ToLower(strings.TrimSpace(tc.SpanID)); IsValidSpanID(candidate) {
			spanID = candidate
		}
	}
	if traceID == "" {
		traceID = NewTraceID()
	}
	if spanID == "" {
		spanID = NewSpanID()
	}
	return "00-" + traceID + "-" + spanID + "-01"
}

// ParseTraceparent parses a W3C traceparent header into TraceContext.
func ParseTraceparent(header string) (TraceContext, bool) {
	parts := strings.Split(strings.TrimSpace(header), "-")
	if len(parts) != 4 {
		return TraceContext{}, false
	}
	ver := strings.ToLower(parts[0])
	if len(ver) != 2 || ver == "ff" || !isHexString(ver) {
		return TraceContext{}, false
	}
	traceID := strings.ToLower(parts[1])
	spanID := strings.ToLower(parts[2])
	flags := strings.ToLower(parts[3])
	if !IsValidTraceID(traceID) || !IsValidSpanID(spanID) || len(flags) != 2 || !isHexString(flags) {
		return TraceContext{}, false
	}
	return TraceContext{TraceID: traceID, SpanID: spanID}, true
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}
