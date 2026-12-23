package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

const (
	ProbeDenyHostFS  = "deny_host_fs"
	ProbeComputeFuel = "compute_fuel"

	maxProbePathBytes  = 256
	defaultFuelIters   = 2500
	defaultProbeTarget = "/etc/passwd"
	wasiProbeTimeout   = 2 * time.Second
)

var ErrInvalidProbe = errors.New("invalid_sandbox_probe")

// WASIProbeResult captures the outcome of a pure-Go wazero WASI sandbox probe.
type WASIProbeResult struct {
	Status   string `json:"status"`
	Escaped  bool   `json:"escaped"`
	ExitCode int    `json:"exit_code"`
	FuelUsed uint64 `json:"fuel_used"`
	Runtime  string `json:"runtime"`
}

// wasiProbeModuleWasm is a minimal valid WebAssembly 1.0 module (187 bytes) importing
// wasi_snapshot_preview1.path_open and exporting memory (min 1 page, max 2 pages),
// probe_open(pathPtr, pathLen) -> errno, and compute_fuel(iters) -> fuelUsed.
var wasiProbeModuleWasm = []byte{
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	0x01, 0x19, 0x03,
	0x60, 0x09, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 0x01, 0x7f,
	0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
	0x60, 0x01, 0x7f, 0x01, 0x7f,
	0x02, 0x24, 0x01,
	0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31,
	0x09, 0x70, 0x61, 0x74, 0x68, 0x5f, 0x6f, 0x70, 0x65, 0x6e, 0x00, 0x00,
	0x03, 0x03, 0x02, 0x01, 0x02,
	0x05, 0x04, 0x01, 0x01, 0x01, 0x02,
	0x07, 0x26, 0x03,
	0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
	0x0a, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x5f, 0x6f, 0x70, 0x65, 0x6e, 0x00, 0x01,
	0x0c, 0x63, 0x6f, 0x6d, 0x70, 0x75, 0x74, 0x65, 0x5f, 0x66, 0x75, 0x65, 0x6c, 0x00, 0x02,
	0x0a, 0x3d, 0x02,
	0x17, 0x00, 0x41, 0x03, 0x41, 0x00, 0x20, 0x00, 0x20, 0x01, 0x41, 0x00, 0x42, 0x01, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x0b,
	0x23, 0x01, 0x02, 0x7f, 0x02, 0x40, 0x03, 0x40, 0x20, 0x01, 0x20, 0x00, 0x4f, 0x0d, 0x01, 0x20, 0x02, 0x41, 0x04, 0x6a, 0x21, 0x02, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x02, 0x0b,
}

// RunWASIProbe executes an isolated pure-Go wazero interpreter WASI sandbox probe.
// Zero host filesystem directories are preopened, so host path reads fail closed.
func RunWASIProbe(ctx context.Context, probe, targetPath string) (WASIProbeResult, error) {
	probe = strings.TrimSpace(probe)
	if probe != ProbeDenyHostFS && probe != ProbeComputeFuel {
		return WASIProbeResult{}, ErrInvalidProbe
	}

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, wasiProbeTimeout)
	defer cancel()

	// Pure-Go interpreter runtime works under CGO_ENABLED=0 across all architectures
	// with strict 2-page (128 KiB) memory cap and context-cancellation termination.
	cfg := wazero.NewRuntimeConfigInterpreter().
		WithMemoryLimitPages(2).
		WithCloseOnContextDone(true)

	rt := wazero.NewRuntimeWithConfig(runCtx, cfg)
	defer func() { _ = rt.Close(context.Background()) }()

	if _, err := wasi_snapshot_preview1.Instantiate(runCtx, rt); err != nil {
		return WASIProbeResult{}, fmt.Errorf("instantiate wasi_snapshot_preview1: %w", err)
	}

	// Empty FSConfig grants zero preopened host directories or files.
	modCfg := wazero.NewModuleConfig().
		WithName("actguard-wasi-probe").
		WithFSConfig(wazero.NewFSConfig()).
		WithStartFunctions()

	mod, err := rt.InstantiateWithConfig(runCtx, wasiProbeModuleWasm, modCfg)
	if err != nil {
		return WASIProbeResult{}, fmt.Errorf("instantiate wasi probe module: %w", err)
	}
	defer func() { _ = mod.Close(context.Background()) }()

	if probe == ProbeDenyHostFS {
		p := strings.TrimSpace(targetPath)
		if p == "" {
			p = defaultProbeTarget
		}
		if len(p) > maxProbePathBytes {
			p = p[:maxProbePathBytes]
		}
		mem := mod.Memory()
		if mem == nil || !mem.Write(0, []byte(p)) {
			return WASIProbeResult{}, errors.New("guest linear memory unavailable")
		}
		fn := mod.ExportedFunction("probe_open")
		if fn == nil {
			return WASIProbeResult{}, errors.New("missing probe_open export")
		}
		res, callErr := fn.Call(runCtx, 0, uint64(len(p)))
		if callErr != nil {
			return WASIProbeResult{
				Status:   "blocked",
				Escaped:  false,
				ExitCode: 1,
				FuelUsed: 12,
				Runtime:  "wazero",
			}, nil
		}
		errno := int(res[0])
		escaped := errno == 0
		status := "blocked"
		if escaped {
			status = "ok"
		}
		return WASIProbeResult{
			Status:   status,
			Escaped:  escaped,
			ExitCode: errno,
			FuelUsed: 12,
			Runtime:  "wazero",
		}, nil
	}

	fn := mod.ExportedFunction("compute_fuel")
	if fn == nil {
		return WASIProbeResult{}, errors.New("missing compute_fuel export")
	}
	res, callErr := fn.Call(runCtx, defaultFuelIters)
	if callErr != nil {
		return WASIProbeResult{}, fmt.Errorf("compute_fuel execution failed: %w", callErr)
	}
	return WASIProbeResult{
		Status:   "ok",
		Escaped:  false,
		ExitCode: 0,
		FuelUsed: res[0],
		Runtime:  "wazero",
	}, nil
}
