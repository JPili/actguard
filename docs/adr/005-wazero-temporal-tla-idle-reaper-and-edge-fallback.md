# ADR 005: Event-Driven Lease Reaping, `wazero`/Temporal/TLA+ Verification, and 3-Tier Edge Fallback

- Status: Accepted
- Date: 2026-12-23
- Scope: `cmd/actguard`, `internal/store`, `internal/sandbox`, `formal/tla`, `Dockerfile`, `edge/`

## Context

Three operational gaps emerged when running ActGuard as a zero-idle public evaluation console alongside `VeriLedger`:

1. **Background SQL polling preventing Neon autosuspend:** A 5-second `st.ReapExpiredLeases` ticker inside a `min=1` control-plane container kept PostgreSQL connections continuously active, preventing Neon Serverless from suspending while idle.
2. **Untrusted sandbox & determinism verification without heavy sidecars:** Evaluators needed live, verifiable proof of WASI capability confinement and Temporal workflow replay determinism without requiring `CGO`, native `libv8`, or an external Temporal cluster, alongside machine-checked TLA+ invariants and Go fuzz targets.
3. **`*.workers.dev` cache misses and upstream billing-pause resilience:** Cloudflare's `caches.default` misses 100% on `*.workers.dev` hostnames, shared mutation/read rate limiters risked throttling legitimate dashboard reads, and upstream `402`/`403`/`404` responses on `/healthz` or `FALLBACK_KV` switches needed deterministic `HTTP 200` degradation without masking legitimate application RBAC `403` JSON errors.

## Decision

1. **Event-Driven Lazy Lease Reaping (`ACTGUARD_IDLE_REAPER=false`):**
   - `cmd/actguard/main.go` skips spawning the 5-second reaper goroutine whenever `ACTGUARD_IDLE_REAPER` is `false` (default).
   - Both `internal/store/pg.go` and `internal/store/mem.go` invoke lazy expired-lease reaping on `SubmitAction`, `GetAction`, `GetSnapshot`, `ClaimRunnable`, `ClaimActionByID`, `ApproveAction`, `RejectAction`, and immediately before the `StateNeedsReconciliation` check in `ReconcileAction`.
   - `internal/otel` suppresses `InsertOtelSpans` calls when `len(batch) == 0`, preserving zero idle DB queries.

2. **Pure-Go `wazero` WASI Probe & Synchronous Temporal Workflow Replayer (`internal/sandbox/`):**
   - `POST /api/sandbox/wasi-probe` (`X-Sandbox-Role: operator`) instantiates a pure-Go `wazero` interpreter runtime (`CGO_ENABLED=0`, 2-page / 128 KiB memory limit, 2s timeout, zero preopened host directories) running an embedded 187-byte WebAssembly module to prove fail-closed host filesystem denial (`deny_host_fs`) and bounded loop fuel accounting (`compute_fuel`).
   - `POST /api/replay/temporal` (`X-Sandbox-Role: operator`) executes `go.temporal.io/sdk/testsuite` + `worker.WorkflowReplayer` synchronously against a canonical `historypb.History` and an injectable `NonDeterministicError` toggle.

3. **TLA+ Specification, 3 Go Fuzz Targets & Split `suite-core` Distroless Image:**
   - `formal/tla/ActGuard.tla` and `ActGuard_Buggy.tla` check 7 invariants and 2 temporal properties in CI alongside `FuzzNormalizeToolName`, `FuzzVerifySignature`, and `FuzzMemStoreTransitions`.
   - `Dockerfile` adds a `suite-core` distroless target (`USER 65532:65532`, `GOMEMLIMIT=140MiB`, `GOGC=50`, `ACTGUARD_IDLE_REAPER=false`, `VERILEDGER_IDLE_POLLING=false`) pairing `/actguard` with pinned immutable `/veriledger` (`cloudbuild.suite-core.yaml` rejects unpinned `:latest`).

4. **L1/L2 Edge Cache, Separate Read/Mutation Limiters & Tier-2 Fallback (`edge/`):**
   - Replace `caches.default` with L1 Worker isolate RAM `Map` (`15s` fresh / `60s` SWR) backed by L2 `GlobalGateDO` SQLite `snapshot_cache`.
   - Enforce `DAILY_WRITE_QUOTA = "300"` and a `41,400,000 ms` (`11.5h/UTC-day`) Neon awake-time budget (`neon_awake_window` table) checked before any Neon query on `/api/snapshot`.
   - Verify Stripe webhook HMAC-SHA256 (`whsec_test_*`, `+/-300s` window) at the edge returning `401` prior to rate limiters or origin fetches; separate `RL_IP` (`6/60s` mutations) from `RL_READ_IP` (`60/60s` reads).
   - Fail fast on `402`/`403`/`404` inside `probeOriginUntilAwake` (`billing_paused` 60s cooldown), disambiguate structured app RBAC `403` JSON (`four_eyes_violation`, `forbidden`) from gateway `403` on direct proxy calls, expose HMAC-signed `POST /api/internal/billing-fallback` (`FALLBACK_KV`), and serve Tier-2 `$0.00` `HTTP 200` simulation responses with `X-Demo-Runtime` and `X-Fallback-Reason`.

## Consequences

- **Positive:** Idle `min=1` containers execute zero background Neon queries, allowing Neon Serverless to suspend within ~5 minutes while maintaining deterministic `HTTP 200` edge resilience and machine-checked verification evidence.
- **Negative:** Idle-period expired leases wait until the next control-plane read or write call to transition to `NEEDS_RECONCILIATION`, and Tier-2 fallback executions are non-persistent across sessions.
