package chaos

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/JPili/actguard/internal/mcp"
	"github.com/JPili/actguard/internal/store"
)

func TestChaosAllThreePresetsPassOracle(t *testing.T) {
	st := store.NewMemStore()
	mcpSrv := mcp.NewServer(st, nil, "chaos-mcp", 30*time.Second)
	eng := NewEngine(st, nil, mcpSrv, "whsec_test_chaos", "chaos-worker", 2, nil)

	for _, preset := range []string{
		PresetConcurrentRefundHMACRBAC,
		PresetMidflightCrashReconcile,
		PresetMcpToolSmuggling,
	} {
		res, err := eng.Run(context.Background(), preset, 20)
		if err != nil {
			t.Fatalf("preset %s error: %v", preset, err)
		}
		if !res.Verdict.Passed {
			t.Fatalf("preset %s failed oracle: %+v", preset, res.Verdict)
		}
	}
}

func TestChaosSemaphoreEnforcesMaxInflight2(t *testing.T) {
	st := store.NewMemStore()
	eng := NewEngine(st, nil, nil, "whsec_test_chaos", "chaos-worker", 2, nil)

	// Occupy both slots directly to deterministically test semaphore exhaustion -> ErrChaosBusy.
	eng.sem <- struct{}{}
	eng.sem <- struct{}{}

	var wg sync.WaitGroup
	wg.Add(1)
	var gotErr error
	go func() {
		defer wg.Done()
		_, gotErr = eng.Run(context.Background(), PresetMcpToolSmuggling, 1)
	}()
	wg.Wait()

	<-eng.sem
	<-eng.sem

	if !errors.Is(gotErr, ErrChaosBusy) {
		t.Fatalf("expected ErrChaosBusy when 2 slots occupied, got %v", gotErr)
	}
}
