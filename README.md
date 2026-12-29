# ActGuard

[![CI](https://github.com/JPili/actguard/actions/workflows/ci.yml/badge.svg)](https://github.com/JPili/actguard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**ActGuard** is a deterministic, fail-closed Action Control Plane for autonomous agent tool calls, webhooks, and state-mutating API side effects.

It enforces at-most-once execution via PostgreSQL 16 lease fencing and idempotency keys, isolates four-eyes human approval in SQL, quarantines mid-flight crashes into `NEEDS_RECONCILIATION`, verifies raw-body `HMAC-SHA256` webhooks, intercepts Model Context Protocol (MCP) `tools/call` payloads, isolates untrusted checks inside a pure-Go `wazero` WASI sandbox, and verifies workflow determinism via an in-process `go.temporal.io/sdk` replayer.

**Live Evaluation Console:** https://actguard-console.basespan.workers.dev (zero-login interactive sandbox backed by Cloudflare Workers + `GlobalGateDO`, Neon PostgreSQL 16, Cloud Run `suite-core`, and OpenTelemetry; cold origin wakes return `202 Accepted` while compute starts, and cap fallbacks serve deterministic Tier-2 `HTTP 200` edge simulation).

![ActGuard Control Plane Demo](docs/assets/actguard-demo.gif)

## Distributed Verification Suite

| Repository | Scope | Live Sandbox |
| :--- | :--- | :--- |
| **[`JPili/actguard`](https://github.com/JPili/actguard)** | **Action Control Plane (Go + Postgres 16 + MCP + `wazero` + Temporal)** - lease fencing, four-eyes RBAC, Stripe HMAC, TLA+/fuzz tests, and Edge Gate | [actguard-console.basespan.workers.dev](https://actguard-console.basespan.workers.dev) |
| [`JPili/veriledger`](https://github.com/JPili/veriledger) | **Double-Entry Financial Ledger (Rust + Tonic gRPC + WASM + Kani)** - balanced journal entries, inclusion proofs, `127 KB` WASM verifier, and ISO 20022/USDC | [veriledger-edge.basespan.workers.dev](https://veriledger-edge.basespan.workers.dev) |
| [`JPili/actguard-infra-chaos`](https://github.com/JPili/actguard-infra-chaos) | **Chaos Engine, `chDB` Analytics, RLVR Oracle & OpenTofu** - deterministic chaos presets, ClickHouse Parquet benchmarks, Hypothesis RLVR, and pod-kill CI | [actguard-infra-chaos-edge.basespan.workers.dev](https://actguard-infra-chaos-edge.basespan.workers.dev) |
| [`JPili/turnbench-rtc`](https://github.com/JPili/turnbench-rtc) | **Real-Time WebRTC & Voice-AI Telemetry (Next.js 15 + LiveKit SFU)** - `45s` JWT token gate, ICE loopback, bounded drop-oldest queue, and L4 benchmarks | [turnbench-rtc.basespan.workers.dev](https://turnbench-rtc.basespan.workers.dev) |

## Architecture

```mermaid
flowchart LR
    UI["Browser Console (web/out)"] -->|HTTPS / Same-Origin| Edge["Cloudflare Edge Worker (edge/)"]
    Edge -->|RL_IP 6/60s + RL_READ_IP 60/60s + GlobalGateDO 300/d & 11.5h cap| Edge
    Edge -->|GET /api/snapshot via L1 RAM + L2 DO Cache -> Neon HTTPS| PG[("PostgreSQL 16 / Neon")]
    Edge -->|12h Cron: TLS ApiVersions v0 Probe| Kafka[("Managed Serverless Kafka")]
    Edge -->|X-Origin-Secret + <=2.5s timeout -> 202 or Tier-2 200 Fallback| Go["Go Control Plane (suite-core PID 1, pgxpool, MCP, wazero, Temporal Replayer)"]
    SDK["SDK / CLI / MCP Clients"] -->|Bearer JWT + X-Origin-Secret| Go
    Go -->|ACID Leases, Lazy Reaping, Outbox, otel_spans| PG
    Go -.->|h2c gRPC :50051 + /veriledger/* proxy :8081| VL["VeriLedger (static musl)"]
    Go -.->|Optional lazy-spawn /v1/* proxy (5m idle reap)| Chaos["Chaos Engine (127.0.0.1:8082)"]
    Go -.->|Optional OTLP/HTTP| OTel["Tempo / OTLP Collector"]
```

## Core Guarantees

- **Idempotency, Lease Fencing, and Event-Driven Lazy Reaping:** `INSERT ... ON CONFLICT (idempotency_key) DO NOTHING` prevents duplicate submissions. Workers claim runnable rows (`QUEUED`, `APPROVED`) using `SELECT FOR UPDATE SKIP LOCKED` and fence completions on `WHERE id = $1 AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3`. `ACTGUARD_IDLE_REAPER` defaults to `false`, eliminating background 5s DB ticker wakeups when idle and invoking lazy expired-lease reaping inside `pg.go` and `mem.go` on action/snapshot operations and before `ReconcileAction`.

- **Crash Quarantine (`NEEDS_RECONCILIATION`):** Expired `IN_FLIGHT` leases are quarantined to `NEEDS_RECONCILIATION` instead of blindly retried. Operators resolve ambiguous crashes explicitly via `COMMIT_EXTERNAL`, `ABORT_SAFE`, or stored JSON-delta rollbacks.

- **SQL-Enforced Four-Eyes RBAC:** PostgreSQL enforces `CHECK (approver_id IS NULL OR approver_id <> requester_id)` and `CHECK (state NOT IN ('APPROVED', 'REJECTED') OR approver_id IS NOT NULL)` alongside Go role enforcement (`viewer`, `operator`, `approver`).

- **Edge and Origin Raw-Body Webhook Verification:** Both the Edge Worker and Go origin verify `POST /api/webhooks/stripe` against raw request bytes using constant-time `HMAC-SHA256` (`STRIPE_TEST_WEBHOOK_SECRET` `whsec_test_*` test keys only) and a +/-300s timestamp window. Invalid signatures fail with `401` at the edge before `RL_IP`, `GlobalGateDO`, or origin wakeups, and Postgres deduplicates events on `UNIQUE (provider, event_id)` with `payload_sha256` mismatch detection.

- **MCP Proxy and Smuggling Guard:** `POST /mcp` and `actguard mcp-proxy` normalize tool names, reject zero-width characters, control bytes, combining marks, and path separators with JSON-RPC `-32003 POLICY_TOOL_BLOCKED`, clamp dangerous verbs (`delete_`, `refund_`, `exec_`, `shell_`), and pause unapproved write calls with `-32004 APPROVAL_REQUIRED`.

- **Pure-Go `wazero` WASI Sandbox and Synchronous Temporal Replayer:** `POST /api/sandbox/wasi-probe` (`X-Sandbox-Role: operator`) executes an isolated `CGO_ENABLED=0` `wazero` interpreter module with 2-page (128 KiB) linear memory limits and an empty `FSConfig` (`deny_host_fs` fails closed on host paths such as `/etc/passwd`; `compute_fuel` meters bounded execution). `POST /api/replay/temporal` runs `go.temporal.io/sdk/testsuite` + `worker.WorkflowReplayer` synchronously in-process against deterministic history vs. an injectable `NonDeterministicError` toggle with zero external Temporal server required.

- **TLA+ Formal Model and Go Fuzz Suites:** `formal/tla/` verifies 7 safety invariants and 2 temporal properties (`ActGuard.tla`) alongside a mutation witness (`ActGuard_Buggy.tla` violating `InvFourEyesRBAC`), complemented by `FuzzNormalizeToolName`, `FuzzVerifySignature`, and `FuzzMemStoreTransitions`, all inspectable in the static console's Verification Lab.

- **3-Tier Edge Cache, Quotas, and `100%` HTTP `200` Fallback:** The Cloudflare Worker uses L1 isolate RAM (`15s` fresh / `60s` SWR) backed by L2 `GlobalGateDO` SQLite `snapshot_cache`. It enforces `300` writes/UTC-day and `11.5h/UTC-day` (`41,400,000 ms`) Neon awake budgets, partitions `RL_IP` (`6/60s` mutations) from `RL_READ_IP` (`60/60s` reads), fails fast on gateway `402`/`403`/`404` wake probes, and emits `X-Demo-Runtime` + `X-Fallback-Reason`.

- **Consolidated `suite-core` Distroless Image:** `Dockerfile` provides both standalone `actguard` and `suite-core` (`gcr.io/distroless/static-debian12:nonroot`, `USER 65532:65532`, `GOMEMLIMIT=140MiB`, `GOGC=50`, `ACTGUARD_IDLE_REAPER=false`, `VERILEDGER_IDLE_POLLING=false`) supervising static musl `/veriledger` on `127.0.0.1:50051` / `:8081` with `cloudbuild.suite-core.yaml` requiring an immutable pinned `VERILEDGER_IMAGE`.

## Quickstart

### 1. Initialize Project Config (`@jpili/actguard`)

```bash
npx @jpili/actguard init
```

This generates `actguard.config.json`, `mcp-policies.json`, and `.env.example` (with `ACTGUARD_ORIGIN_SECRET` left empty for local sandbox quickstart curls and test-only `whsec_test_placeholder_change_me`). `actguard status` and `actguard mcp-proxy` automatically load `actguard.config.json` and enforce `mcp-policies.json` from the working directory (or via `--config` / `--policies`), while the Go control plane reads `ACTGUARD_*` environment variables.

### 2. Run Locally with Docker Compose

Start PostgreSQL 16 (initialized with `migrations/001_init.up.sql`) and the Go control plane in sandbox evaluation mode:

```bash
docker compose up --build
```

Verify control-plane health, run a deterministic chaos preset, and exercise the `wazero` WASI and Temporal replay probes:

```bash
curl -sS http://127.0.0.1:8080/healthz
curl -sS -X POST http://127.0.0.1:8080/api/chaos/run \
  -H 'Content-Type: application/json' \
  -H 'X-Sandbox-Role: operator' \
  -d '{"preset":"concurrent_refund_hmac_rbac","concurrency":20}'
curl -sS -X POST http://127.0.0.1:8080/api/sandbox/wasi-probe \
  -H 'Content-Type: application/json' \
  -H 'X-Sandbox-Role: operator' \
  -d '{"probe":"deny_host_fs"}'
curl -sS -X POST http://127.0.0.1:8080/api/replay/temporal \
  -H 'Content-Type: application/json' \
  -H 'X-Sandbox-Role: operator' \
  -d '{"inject_nondeterminism":false}'
```

### 3. Local Go Control Plane and Edge Worker

Apply `migrations/001_init.up.sql` to your PostgreSQL 16 instance, then run the Go binary directly:

```bash
export ACTGUARD_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/actguard?sslmode=disable"
export ACTGUARD_SANDBOX_MODE="true"
export ACTGUARD_IDLE_REAPER="false"
export ACTGUARD_STRIPE_WEBHOOK_SECRET="whsec_test_placeholder_change_me"
go run ./cmd/actguard serve
```

Build the static console and test the Cloudflare Edge Worker locally:

```bash
npm ci
npm --prefix web run typecheck && npm --prefix web run build
npm --prefix edge run typecheck && npm --prefix edge test
```

## Verification and Documentation

The CI pipeline (`.github/workflows/ci.yml`) enforces:

- **Contracts and Migrations:** `buf lint`, `buf breaking` against `origin/main^`, and `001_init.up.sql` -> `001_init.down.sql` -> `001_init.up.sql` PostgreSQL 16 idempotency.
- **Go Control Plane, Fuzzing & TLA+:** `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` (including 50x PostgreSQL 16 concurrency, `wazero` WASI, and Temporal replay tests), `TestMemoryRSSBudget`, 3 fuzz targets (`FuzzNormalizeToolName`, `FuzzVerifySignature`, `FuzzMemStoreTransitions`), TLC TLA+ proof (`ActGuard.tla` pass + `ActGuard_Buggy.tla` `InvFourEyesRBAC` violation), `golangci-lint`, `govulncheck ./...`, and `go test -bench=. -benchmem ./benchmarks/...`.
- **TypeScript and Edge:** Strict `tsc --noEmit` and `vitest` across `packages/sdk`, `packages/cli`, `action`, and `edge` (Miniflare Workers + Durable Objects), plus `npm pack --dry-run`.
- **Web E2E and Security:** Next.js static export (`web/out/`), Playwright E2E suite, `gitleaks`, and `trivy` filesystem and distroless container scans.

- **Reproducible and Signed Multi-Silicon Benchmarks:** Local Go microbenchmarks (`benchmarks/bench_test.go`) and `k6` scripts (`benchmarks/k6-chaos-load.js`) pair with signed 3-node GCE artifacts under [`benchmarks/signed/`](benchmarks/signed/sha256sums.txt). Recorded runs include `c3-standard-4` `GVNIC` at `1,900.68 RPS` (`0.00%` failed requests) and `n2-standard-4` `/dev/kvm` Firecracker `v1.10.1` cold boot `p50=243.23 ms` vs. `wazero` `p50=0.1612 ms` and Temporal replay `p50=0.4758 ms`, verified via `sha256sum -c sha256sums.txt`.

## Pricing and Pilot Plans

ActGuard is Apache-2.0 open source for self-hosting. Teams looking for a managed staging control plane, custom policy packs, or deployment integration can start with a Pro Pilot or Enterprise Pilot:

| Tier | Pricing | Included Scope | Intake |
| :--- | :--- | :--- | :--- |
| **OSS Self-Hosted** | `$0` (Apache-2.0) | Full Go control plane, PostgreSQL 16 migrations, `@jpili/actguard` CLI/SDK, GitHub Action, and TLA+/fuzz verification | [Quickstart](#quickstart) |
| **Pro Pilot** | `$99 / mo` | Managed single-tenant sandbox/staging gate, custom MCP policy templates, webhook test harness tuning, and async GitHub support | [Start Pro Pilot (Polar)](https://buy.polar.sh/polar_cl_UQxRtOLbndwNpcKQPJZarYRNdpSdXSAUo5Ew30tFmIs) |
| **Enterprise Pilot** | `$750 - $3,500 / mo` | Dedicated VPC/Cloud Run control plane, custom OIDC/JWKS + four-eyes approval workflows, formal TLA+ invariant extensions, and SLA-backed incident reconciliation | [Request Enterprise Pilot](https://github.com/JPili/actguard/issues/new?title=ActGuard+Enterprise+Pilot+Intake) |

Further reading:

- [ADR 001: PostgreSQL 16 Lease Fencing and Crash Reconciliation](docs/adr/001-postgres-lease-fencing.md)
- [ADR 002: Cloudflare Edge Gate, Zero-Wake Snapshots, and 202 Warm-Up](docs/adr/002-cf-edge-gate-and-snapshot.md)
- [ADR 003: Go PID 1 Supervisor, Memory Budget, and Optional Sidecar Hooks](docs/adr/003-go-pid1-supervisor-memory.md)
- [ADR 004: MCP Tool-Call Proxy, Verb Clamping, and SQL Four-Eyes RBAC](docs/adr/004-mcp-proxy-four-eyes-rbac.md)
- [ADR 005: Event-Driven Lease Reaping, `wazero`/Temporal/TLA+ Verification, and 3-Tier Edge Fallback](docs/adr/005-wazero-temporal-tla-idle-reaper-and-edge-fallback.md)
- [Known Limitations and Non-Goals](docs/KNOWN_LIMITATIONS.md)
- [Security Policy](SECURITY.md)
- [Reproducible Benchmarks](benchmarks/README.md) · [Signed Benchmark SHA-256 Manifest](benchmarks/signed/sha256sums.txt)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
