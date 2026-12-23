# Known Limitations and Non-Goals

This document records the explicit operational bounds, intentional non-goals, and deployment tradeoffs in `ActGuard`.

## 1. Evaluation Sandbox vs. Live Production Traffic

- **No live production customer traffic or billing:** `ActGuard` is an evaluation control plane and verification suite. It has no live production customer tenants, no live payment processing, and no external Stripe refund settlement.
- **Default fail-closed authentication (`ACTGUARD_SANDBOX_MODE=false`):** In production mode, the Go control plane refuses to boot unless `ACTGUARD_JWKS_URL`, `ACTGUARD_JWT_ISSUER`, `ACTGUARD_JWT_AUDIENCE`, and `ACTGUARD_DATABASE_URL` are configured. Bearer tokens are verified against `RS256` or `ES256` JWKS keys (`alg=none` and `HS*` are rejected), and `X-Sandbox-Role` / `X-Actor-Id` headers are ignored.
- **Sandbox evaluation mode (`ACTGUARD_SANDBOX_MODE=true`):** Intended solely for local evaluation, Docker Compose demos, and public sandboxes where callers switch `viewer`, `operator`, and `approver` headers (`X-Sandbox-Role`, `X-Actor-Id`). Do not expose `ACTGUARD_SANDBOX_MODE=true` on untrusted networks holding real credentials or production state.

## 2. Stripe Webhook Secret Guard (`whsec_test_*`)

- Both `internal/config` and the Edge Worker (`edge/src/index.ts`) restrict webhook signatures to test-mode secrets prefixed with `whsec_test_`.
- **Non-goal in this release:** Executing live-mode Stripe refunds is intentionally blocked at startup validation so evaluation deployments cannot accept or trigger real monetary side effects. Operators adapting ActGuard for live accounts must explicitly replace the prefix guard in `internal/config/config.go` and bind an external executor.

## 3. Event-Driven Lazy Lease Reaping vs. Background Ticker

- `ACTGUARD_IDLE_REAPER` defaults to `false` so idle `min=1` containers execute zero periodic SQL queries and allow Neon PostgreSQL to auto-suspend cleanly.
- **Tradeoff:** Expired `IN_FLIGHT` leases transition to `NEEDS_RECONCILIATION` lazily on the next `SubmitAction`, `GetAction`, `GetSnapshot`, `ClaimRunnable`, `ClaimActionByID`, `ApproveAction`, `RejectAction`, or `ReconcileAction` call rather than within a fixed 5-second wall-clock ticker while idle. Operators requiring proactive background reaping when traffic is absent can set `ACTGUARD_IDLE_REAPER=true`.

## 4. `wazero` WASI Probe, Temporal Replayer, and TLA+ Model Bounds

- **`wazero` WASI probe (`POST /api/sandbox/wasi-probe`):** Runs a minimal 187-byte WebAssembly 1.0 module under `wazero`'s pure-Go interpreter (`CGO_ENABLED=0`, 2-page / 128 KiB memory limit, 2s timeout, empty `FSConfig`) to verify capability isolation (`deny_host_fs` and `compute_fuel`). It is a deterministic containment probe, not a general-purpose user-uploaded WASM multi-tenant FaaS host.
- **Temporal workflow replayer (`POST /api/replay/temporal`):** Executes `go.temporal.io/sdk/testsuite` + `worker.WorkflowReplayer` synchronously in-process against a canonical recorded `historypb.History` and an injectable `NonDeterministicError` toggle. It does not require or connect to an external Temporal server cluster.
- **TLA+ model checking (`formal/tla/`):** `ActGuard.cfg` checks bounded finite domains (`Actions={"a1","a2"}`, `Workers={"w1","w2"}`, `Actors={"u1","u2"}`, `IdemKeys={"k1","k2"}`, `MaxAttempt=3`, `MaxTime=4`). Finite-state TLC verification proves the modeled transitions obey the 7 invariants and 2 temporal properties within those bounds, and `ActGuard_Buggy.tla` confirms `InvFourEyesRBAC` violation detection, without replacing runtime SQL constraints and race tests.

## 5. Edge Caching, Quotas, and Tier-2 Simulation Fallback

- **L1 + L2 edge snapshot cache:** On `*.workers.dev`, Cloudflare's `caches.default` acts as a no-op. `edge/` uses L1 Worker isolate RAM (`15s` fresh, `60s` stale-while-revalidate) backed by L2 `GlobalGateDO` SQLite `snapshot_cache`, trading strict read-after-write immediacy on passive `GET /api/snapshot` loads for zero origin wakeups (`<= 1.5` requests per initial session load).
- **Daily caps & billing-pause fail-fast:** `GlobalGateDO` enforces `300` writes/UTC-day (`DAILY_WRITE_QUOTA`) and an `11.5h/UTC-day` (`41,400,000 ms`) Neon awake-time cap checked before Neon reads. When `FALLBACK_KV` `FORCE_EDGE_FALLBACK=true` is set (manually or via HMAC-signed `POST /api/internal/billing-fallback`), caps trip, or wake probes hit `402`/`403`/`404`, the Worker serves deterministic Tier-2 `HTTP 200` simulation responses (`X-Demo-Runtime: edge-fallback`) instead of failing. Tier-2 fallback responses do not persist to PostgreSQL.
- **Edge rate gates:** Browser-originated mutations are limited to `6/60s/IP` (`RL_IP`) and `30/60s` globally (`GlobalGateDO`), while origin-proxied reads (`/api/actions/*`, `/api/traces`) use a separate `60/60s/IP` bucket (`RL_READ_IP`). High-throughput programmatic callers must target the Go origin directly with `X-Origin-Secret` and OIDC Bearer tokens.

## 6. Signed `U4` Multi-Silicon Scope & Telemetry Bounds

- **Signed `U4` 3-node GCE run verified (`benchmarks/signed/`):** Ephemeral `c3-standard-4` (`GVNIC` `gve`), `n2-standard-4` (`/dev/kvm` nested Firecracker `v1.10.1` vs. `wazero` & Temporal replay), and `e2-standard-4` (`k6`) artifacts are committed with `sha256sums.txt` (`sha256sum -c sha256sums.txt` verified, `Listed 0 items.` post-run teardown proof). Those numbers reflect isolated ephemeral VM benchmarks (`ACTGUARD_SANDBOX_MODE=true`), not multi-region production traffic; `U2a-CRJ` GPU STT/TTS benchmarks remain outside `ActGuard`'s Go/WASI scope.
- **Telemetry ring buffer:** `internal/otel` uses a bounded 1,024-span non-blocking channel and PostgreSQL caps `otel_spans` at 5,000 rows (`trg_otel_spans_ring_buffer`). Configure `OTEL_EXPORTER_OTLP_ENDPOINT` when long-term trace retention is required.
- **Single-region PostgreSQL topology:** State coordination relies on a single PostgreSQL 16 database rather than Raft/Paxos multi-region consensus. When `ACTGUARD_DATABASE_URL` is unset in sandbox mode, `MemStore` keeps state strictly in-memory and resets on restart.
