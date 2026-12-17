package supervisor

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type mockFlusher struct {
	flushed atomic.Bool
}

func (m *mockFlusher) Close(context.Context) error {
	m.flushed.Store(true)
	return nil
}

func TestSupervisorFastReadinessAndGracefulDrain(t *testing.T) {
	flusher := &mockFlusher{}
	sup := New(Options{
		ListenAddr:    "127.0.0.1:0",
		ShutdownGrace: 2 * time.Second,
		Flusher:       flusher,
	})

	ctx, cancel := context.WithCancel(context.Background())
	start := time.Now()
	readyCh := make(chan string, 1)

	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.Run(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), func(addr string) {
			readyCh <- addr
		})
	}()

	addr := <-readyCh
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("listener readiness took too long: %v", time.Since(start))
	}

	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("http get failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("supervisor exit error: %v", err)
	}
	if !flusher.flushed.Load() {
		t.Fatal("expected OTel flusher Close to be called on shutdown")
	}
}

func TestMemoryRSSBudget(t *testing.T) {
	ApplyRuntimeDefaults()
	hwm := ReadVmHWMBytes()
	if hwm == 0 {
		t.Skip("VmHWM unavailable on this OS")
	}
	const maxAllowedBytes = 65 * 1024 * 1024
	t.Logf("VmHWM=%d bytes (%.2f MB)", hwm, float64(hwm)/(1024*1024))
	if hwm > maxAllowedBytes {
		t.Fatalf("peak RSS VmHWM %d exceeds 65 MB budget (%d)", hwm, maxAllowedBytes)
	}
}
