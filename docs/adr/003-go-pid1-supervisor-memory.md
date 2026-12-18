# ADR 003: Go PID 1 Supervisor, Memory Budget, and Optional Sidecar Hooks

- Status: Accepted
- Date: 2026-12-17
- Scope: `cmd/actguard`, `internal/supervisor`, `internal/veriledger`, `internal/otel`

## Context

Containerized free-tier runtime limits (512 MB total container RAM on Render Free) leave little margin for heavy telemetry SDKs, bloated runtime heaps, or orphaned zombie processes when running in a minimal distroless container (`gcr.io/distroless/static-debian12:nonroot`). At the same time, ActGuard needs optional integration hooks for sibling contracts (`veriledger.v1` gRPC and a Python chaos helper) without making them mandatory runtime dependencies.

## Decision

ActGuard ships as a single static Go binary (`CGO_ENABLED=0`) acting as its own PID 1 container supervisor:

1. **Bounded GC and Memory Ceiling:**
   Runtime defaults enforce `GOMEMLIMIT=140MiB` and `GOGC=50`, targeting `<= 65 MB` peak RSS (`VmHWM`) with fast single-binary HTTP listener startup.
2. **PID 1 Signal Handling and Zombie Reaping:**
   `internal/supervisor` traps `SIGTERM` and `SIGINT`, cancels the server context, drains in-flight HTTP requests within a 5s grace window, flushes buffered OpenTelemetry spans, and runs a `waitpid` child-reaping loop when running as PID 1.
3. **Optional Child Process Hooks & Consolidated 1-Container Gateway Proxy:**
   - `ACTGUARD_VERILEDGER_BIN` / `VERILEDGER_HTTP_URL`: When configured, supervises a sibling Rust `veriledger` binary (`127.0.0.1:50051` h2c gRPC with W3C `traceparent` propagation + `127.0.0.1:8081` HTTP reverse-proxied from `/veriledger/*` with prefix stripping). Otherwise `internal/veriledger` degrades gracefully and never blocks ActGuard state transitions.
   - `ACTGUARD_CHAOS_WORKER_CMD` / `ACTGUARD_CHAOS_WORKER_PY`: When configured, single-flight lazy-spawns either the full `actguard-infra-chaos` FastAPI `chaos-engine` (reverse-proxied on `/v1/chaos/*`, `/v1/evals/*`, `/v1/spans`, `/v1/ledger`, `/v1/ledger/*`, `/v1/webhooks/stripe-test`, `/actguard.v1.ChaosService/*`) or the lightweight local `chaos_worker/app.py` fallback on `127.0.0.1:8082`, and auto-reaps the child process after `ACTGUARD_CHAOS_IDLE_TTL` (default `5m`) to keep consolidated container memory within `<= 512 MB`. When unset (including inside the standalone distroless image), `internal/chaos` runs deterministic fault simulations natively in Go.

4. **Pure-HTTP Non-Blocking Telemetry:**
   `internal/otel` avoids heavy OTel collector SDK dependencies by using a bounded 1,024-slot in-memory channel with non-blocking drop semantics. It dual-exports via `net/http` OTLP/HTTP JSON (2s timeout) and batched Postgres inserts (`otel_spans`, capped at 5,000 rows by an `AFTER INSERT` statement trigger), scrubbing sensitive headers and secret prefixes before persistence.

## Consequences

- **Positive:** Single-binary distroless deployment with predictable memory ceiling, zero startup deadlocks if Tempo or `veriledger` is offline, and zero zombie leaks.
- **Negative:** Under sustained trace bursts exceeding the 1,024-span channel or 5,000-row table cap, oldest spans are dropped or pruned to preserve service stability.
