# Known Limitations and Non-Goals

This document records the explicit operational bounds, intentional non-goals, and deployment tradeoffs in `ActGuard`.

## 1. Authentication Modes: Zero-Login Sandbox vs. Production OIDC/JWKS

- **Default fail-closed behavior:** `ACTGUARD_SANDBOX_MODE` defaults to `false` in `internal/config`. When `false`, the Go control plane refuses to boot unless `ACTGUARD_JWKS_URL`, `ACTGUARD_JWT_ISSUER`, `ACTGUARD_JWT_AUDIENCE`, and `ACTGUARD_DATABASE_URL` are configured. Bearer tokens are verified against `RS256` or `ES256` JWKS keys (`alg=none` and `HS*` are rejected), and `X-Sandbox-Role` / `X-Actor-Id` headers are ignored.
- **Sandbox evaluation mode (`ACTGUARD_SANDBOX_MODE=true`):** Intended solely for local evaluation, Docker Compose demos, and public read/chaos sandboxes. Any caller with access to the endpoint can switch `viewer`, `operator`, and `approver` headers (`X-Sandbox-Role`, `X-Actor-Id`). Do not expose `ACTGUARD_SANDBOX_MODE=true` on untrusted networks holding real production credentials or state.

## 2. Stripe Webhook Secret Guard (`whsec_test_*`)

- `internal/config` rejects any non-empty `ACTGUARD_STRIPE_WEBHOOK_SECRET` that does not start with `whsec_test_`.
- **Non-goal in this release:** Executing live-mode production Stripe refunds is intentionally blocked at startup validation so test/evaluation deployments cannot accidentally accept or trigger real monetary side effects. Operators adapting ActGuard for live Stripe accounts must explicitly replace or remove the prefix guard in `internal/config/config.go` and bind an external executor.

## 3. Serverless Compute Sleep and Cold-Start Warm-Up (`202 Accepted`)

- **Sleeping origin compute:** When deployed on scale-to-zero or sleeping compute (such as Render Free), any `/healthz` or proxied request that exceeds the `<= 2500ms` edge timeout after idle sleep returns `202 Accepted` (`{"status":"warming_up","retry_after_ms":3000}`) while `GlobalGateDO` wakes the origin in the background (polling every 3s for up to 45s with a 15s cooldown latch).
- **Neon Serverless cold start and pool limits:** Neon Free (0.25-0.50 CU) may incur cold-start latency on the first connection after scale-to-zero. `pgxpool` is bounded (`MaxConns=10`, `MinConns=0`, `MaxConnIdleTime=30s`) to allow Neon to suspend when idle.
- **Edge snapshot cache freshness:** `GET /api/snapshot` serves Neon rows directly via `@neondatabase/serverless` with a 15s fresh TTL and 60s stale-while-revalidate window (`caches.default`), trading strict read-after-write immediacy on passive dashboard loads for zero origin wakeups.

## 4. Telemetry Buffer and `otel_spans` Ring Cap

- **Non-blocking drop policy:** `internal/otel` uses a bounded 1,024-span in-memory channel. Under sustained bursts exceeding flush throughput (`FlushBatchSize=32`, `FlushInterval=500ms`), new spans are dropped and counted via `DroppedCount()` rather than blocking control-plane requests.
- **Database ring buffer:** The PostgreSQL `trg_otel_spans_ring_buffer` statement trigger caps `otel_spans` at 5,000 rows (`OFFSET 5000`). Older spans are pruned automatically on insert; use `OTEL_EXPORTER_OTLP_ENDPOINT` (Tempo or any OTLP/HTTP collector) when long-term trace retention is required.

## 5. Single-Binary Single-Region Topology vs. Multi-Region Consensus

- ActGuard coordinates state transitions, lease fencing, and four-eyes RBAC through a single PostgreSQL 16 database (`actions`, `action_transitions`, `outbox_events`). It does not implement Raft, Paxos, or active-active multi-region write replication.
- In `ACTGUARD_SANDBOX_MODE=true` with `ACTGUARD_DATABASE_URL` unset, ActGuard falls back to `MemStore` (`internal/store/mem.go`), which is ephemeral in-process memory and loses all state on restart.

## 6. Edge Rate Gates and Optional Sidecar Hooks

- **Edge rate limits:** Browser-originated mutations through `edge/` are capped at 6 requests/60s per IP (`RL_IP`) and 30 requests/60s globally (`GlobalGateDO`), with a 16,384-byte streaming payload cap (`65,536` bytes for `/api/webhooks/stripe`). Programmatic high-throughput callers must target the Go origin directly with `X-Origin-Secret` and OIDC Bearer tokens.
- **Optional sibling interfaces:** `veriledger.v1` h2c gRPC (`ACTGUARD_VERILEDGER_BIN`, `VERILEDGER_HTTP_URL`) and the lazy-spawned idle-reaped Python chaos worker (`ACTGUARD_CHAOS_WORKER_CMD` for full `actguard-infra-chaos` `services/chaos-engine`, or `ACTGUARD_CHAOS_WORKER_PY` for the lightweight `chaos_worker/app.py` local fallback) are optional hooks. Inside the standalone `distroless` Go container image, neither sidecar binary is bundled; `internal/veriledger` degrades to a logged warning and `internal/chaos` runs deterministic fault simulations natively in Go.
