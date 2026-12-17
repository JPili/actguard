package supervisor

import (
	"context"
	"net/http"
	"strings"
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

func TestLazyChaosWorkerSpawnAndIdleReap(t *testing.T) {
	sup := New(Options{
		ChaosWorkerCmd:  "sleep 30",
		ChaosWorkerAddr: "127.0.0.1:1",
		ChaosIdleTTL:    150 * time.Millisecond,
	})

	spawnCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	addr, ok := sup.EnsureChaosWorker(spawnCtx)
	if !ok || addr != "127.0.0.1:1" {
		t.Fatalf("expected lazy chaos worker spawn, got ok=%v addr=%q", ok, addr)
	}
	if !sup.ChaosWorkerRunning() {
		t.Fatal("expected ChaosWorkerRunning() == true right after spawn")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !sup.ChaosWorkerRunning() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("expected idle chaos worker to be auto-reaped after ChaosIdleTTL")
}

func envSliceToMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		if _, dup := out[k]; dup {
			t.Fatalf("duplicate env key %q in child env", k)
		}
		out[k] = v
	}
	return out
}

func TestChildEnvInjection(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"DATABASE_URL=postgres://actguard@neon/main",
		"VERILEDGER_DATABASE_URL=postgres://veriledger@neon/vl",
		"ORIGIN_SECRET=stale-secret",
	}

	// 1. Non-empty OriginSecret + parent VERILEDGER_DATABASE_URL override
	sup := New(Options{OriginSecret: "prod-shared-secret"})
	vlMap := envSliceToMap(t, sup.veriledgerChildEnv(base))
	if vlMap["DATABASE_URL"] != "postgres://veriledger@neon/vl" {
		t.Fatalf("expected veriledger DATABASE_URL override, got %q", vlMap["DATABASE_URL"])
	}
	if vlMap["VERILEDGER_DATABASE_URL"] != "postgres://veriledger@neon/vl" {
		t.Fatalf("expected VERILEDGER_DATABASE_URL preserved, got %q", vlMap["VERILEDGER_DATABASE_URL"])
	}
	if vlMap["ORIGIN_SECRET"] != "prod-shared-secret" || vlMap["ORIGIN_SHARED_SECRET"] != "prod-shared-secret" {
		t.Fatalf("unexpected veriledger origin secrets: %q / %q", vlMap["ORIGIN_SECRET"], vlMap["ORIGIN_SHARED_SECRET"])
	}

	chaosMap := envSliceToMap(t, sup.chaosChildEnv(base))
	if chaosMap["ORIGIN_SECRET"] != "prod-shared-secret" || chaosMap["PYTHONDONTWRITEBYTECODE"] != "1" {
		t.Fatalf("unexpected chaos child env: secret=%q bytecode=%q", chaosMap["ORIGIN_SECRET"], chaosMap["PYTHONDONTWRITEBYTECODE"])
	}

	// 2. Empty OriginSecret in local dev explicitly emits ORIGIN_SECRET="" (disables dev-default mismatch)
	devSup := New(Options{OriginSecret: ""})
	devBase := []string{"PATH=/usr/bin", "DATABASE_URL=postgres://actguard@local/main"}
	devVL := envSliceToMap(t, devSup.veriledgerChildEnv(devBase))
	if devVL["DATABASE_URL"] != "postgres://actguard@local/main" {
		t.Fatalf("expected inherited DATABASE_URL when VERILEDGER_DATABASE_URL unset, got %q", devVL["DATABASE_URL"])
	}
	if v, ok := devVL["ORIGIN_SECRET"]; !ok || v != "" {
		t.Fatalf("expected explicit empty ORIGIN_SECRET on veriledger child, ok=%v val=%q", ok, v)
	}
	if v, ok := devVL["ORIGIN_SHARED_SECRET"]; !ok || v != "" {
		t.Fatalf("expected explicit empty ORIGIN_SHARED_SECRET on veriledger child, ok=%v val=%q", ok, v)
	}

	devChaos := envSliceToMap(t, devSup.chaosChildEnv(devBase))
	if v, ok := devChaos["ORIGIN_SECRET"]; !ok || v != "" {
		t.Fatalf("expected explicit empty ORIGIN_SECRET on chaos child, ok=%v val=%q", ok, v)
	}
}
