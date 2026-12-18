# ADR 002: Cloudflare Edge Gate, Zero-Wake Snapshots, and 202 Warm-Up

- Status: Accepted
- Date: 2026-12-17
- Scope: `edge/`, `internal/auth`, `web/`

## Context

Running a live evaluation console on a $0/mo steady-state budget pairs static edge hosting with sleeping origin compute (Render Free) and scale-to-zero Postgres (Neon Serverless Free). If passive page loads or crawlers hit the Go origin directly, compute wakes unnecessarily and drains free-tier hours. If unauthenticated clients spam chaos endpoints, database and compute quotas exhaust rapidly.

## Decision

ActGuard places a Cloudflare Worker with Static Assets (`edge/`) in front of both the static Next.js console (`web/out/`) and the Go control plane:

1. **Zero-Wake Snapshot Reads & Single-Cron Kafka Heartbeat (`GET /api/snapshot`, `0 */12 * * *`):**
   The Worker queries Neon directly over HTTPS via `@neondatabase/serverless` without waking sleeping Go compute. `BIGINT` and `BIGSERIAL` columns (`outbox_events.id`, `otel_spans.seq_id`, `start_time_ns`, `duration_ns`) are cast with `::text` in SQL so JavaScript callers never lose precision beyond `Number.MAX_SAFE_INTEGER`. Results are cached in `caches.default` using explicit manual stale-while-revalidate metadata (`X-Cached-At`): `age < 15s` serves `HIT`, `15s <= age < 60s` serves `STALE` with single-flight `ctx.waitUntil` refresh, and `age >= 60s` fetches Neon (`MISS`). ActGuard is the sole suite-wide owner of the `0 */12 * * *` Cron trigger, which refreshes the snapshot cache and executes a bounded (`<= 2500ms`) provider-agnostic TCP/TLS Kafka `ApiVersions v0` broker probe (`KAFKA_BOOTSTRAP_SERVERS`, e.g., `ntail.io`, with optional legacy provider self-heal fallback) without touching `ORIGIN_URL`.

2. **Non-Blocking Readiness Probe & Bounded Upstream Timeouts (`GET /healthz`, `<= 2500ms`, `GlobalGateDO`):**
   `/healthz` executes zero Neon queries and probes `${ORIGIN_URL}/healthz` with `X-Origin-Secret` and a 2s timeout. Every upstream fetch to sleeping Render compute enforces `AbortSignal.timeout(<= 2500ms)`. When the origin sleeps or times out, the Worker triggers a single-flight wake inside `GlobalGateDO` (15s cooldown latch, polling `${ORIGIN_URL}/healthz` every 3s for up to 45s) and immediately returns `202 Accepted` (`{"status":"warming_up","retry_after_ms":3000}`).

3. **Partitioned Mutation Guardrails:**
   Browser-originated mutations (`POST /api/*`, `/mcp`, `/actguard.v1.ActGuardService/*`, excluding `/api/webhooks/stripe`) require `Sec-Fetch-Site: same-origin` (plus `Origin` match when present), `Content-Type: application/json` (`415` otherwise), a streaming 16,384-byte body cap (`413`), per-PoP rate limiting (`RL_IP`, 6 req/60s/IP), an explicit chaos preset allowlist, and a fail-closed global SQLite Durable Object gate (`GlobalGateDO`, 30 req/60s globally). Upstream fingerprint and cookie headers (`Server`, `X-Powered-By`, `Via`, `Set-Cookie`) are stripped on API responses. Programmatic callers (SDK, CLI, GitHub Action, Stripe webhooks) target the Go origin directly using Bearer JWT, `X-Origin-Secret`, or `Stripe-Signature`.

4. **Constant-Time Origin Isolation (`X-Origin-Secret`) & Liveness Probe:**
   The Go origin validates `X-Origin-Secret` via `crypto/subtle.ConstantTimeCompare` on every non-`/healthz` route (including optional local gateway proxy routes) before parsing JSON or touching Postgres, returning `403 Forbidden` (`{"error":"forbidden"}`) on mismatch. `GET /healthz` returns an instant in-memory `200 OK` (`{"status":"ok"}` without diagnostics when unauthenticated, full diagnostics when authenticated) with zero Postgres or Kafka queries so platform health checks succeed cleanly.

## Consequences

- **Positive:** Fast edge-cached initial console renders with zero origin wakeups, bounded global mutation throughput, and zero unauthenticated origin bypass.
- **Negative:** Evaluators must allow up to 45s on cold-compute warm-up when triggering live chaos mutations after idle sleep.
