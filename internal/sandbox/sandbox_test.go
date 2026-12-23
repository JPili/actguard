package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWASIProbeDenyHostFS(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{"", "/etc/passwd", "/etc/shadow"} {
		res, err := RunWASIProbe(ctx, ProbeDenyHostFS, target)
		if err != nil {
			t.Fatalf("RunWASIProbe(%q) unexpected error: %v", target, err)
		}
		if res.Status != "blocked" {
			t.Fatalf("expected status=blocked for %q, got %q", target, res.Status)
		}
		if res.Escaped {
			t.Fatalf("expected escaped=false for %q, got true", target)
		}
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero WASI errno exit_code for %q, got 0", target)
		}
		if res.Runtime != "wazero" {
			t.Fatalf("expected runtime=wazero, got %q", res.Runtime)
		}
	}
}

func TestWASIProbeComputeFuel(t *testing.T) {
	res, err := RunWASIProbe(context.Background(), ProbeComputeFuel, "")
	if err != nil {
		t.Fatalf("RunWASIProbe(compute_fuel) unexpected error: %v", err)
	}
	if res.Status != "ok" || res.Escaped || res.ExitCode != 0 {
		t.Fatalf("unexpected compute_fuel result: %+v", res)
	}
	if res.FuelUsed == 0 {
		t.Fatalf("expected positive fuel_used, got 0")
	}
	if res.Runtime != "wazero" {
		t.Fatalf("expected runtime=wazero, got %q", res.Runtime)
	}
}

func TestWASIProbeInvalidProbe(t *testing.T) {
	_, err := RunWASIProbe(context.Background(), "unknown_probe", "")
	if !errors.Is(err, ErrInvalidProbe) {
		t.Fatalf("expected ErrInvalidProbe, got %v", err)
	}
}

func TestTemporalReplayDeterminismAndNonDeterministicErrorToggle(t *testing.T) {
	ctx := context.Background()

	clean, err := RunTemporalReplay(ctx, false)
	if err != nil {
		t.Fatalf("RunTemporalReplay(false) unexpected error: %v", err)
	}
	if !clean.Replayed || clean.NondeterministicError || clean.Error != "" {
		t.Fatalf("expected clean deterministic replay, got %+v", clean)
	}
	if clean.EventsReplayed != 11 {
		t.Fatalf("expected 11 events replayed, got %d", clean.EventsReplayed)
	}
	if clean.SDK != "temporal-go-replayer" {
		t.Fatalf("expected sdk=temporal-go-replayer, got %q", clean.SDK)
	}

	mutated, err := RunTemporalReplay(ctx, true)
	if err != nil {
		t.Fatalf("RunTemporalReplay(true) unexpected error: %v", err)
	}
	if mutated.Replayed {
		t.Fatalf("expected replayed=false when nondeterminism injected, got %+v", mutated)
	}
	if !mutated.NondeterministicError {
		t.Fatalf("expected nondeterministic_error=true, got %+v", mutated)
	}
	if !strings.Contains(strings.ToLower(mutated.Error), "nondetermin") {
		t.Fatalf("expected nondeterminism error message, got %q", mutated.Error)
	}
	if mutated.EventsReplayed != 11 || mutated.SDK != "temporal-go-replayer" {
		t.Fatalf("unexpected mutated metadata: %+v", mutated)
	}
}
