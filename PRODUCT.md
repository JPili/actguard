# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Next.js App Router (`output: 'export'` static bundle at `web/out/`) deployed on Cloudflare Workers with Static Assets, paired with an edge gateway (`edge/`, Cloudflare Workers + `GlobalGateDO`), TypeScript SDK & CLI (`packages/sdk`, `packages/cli` as `@jpili/actguard`), Go Control Plane (`cmd/actguard`, `internal/`), Protobuf v3 / ConnectRPC (`buf`), and PostgreSQL 16 (Neon Serverless Postgres).

## Users

- **Primary Users:** Staff and senior backend/infrastructure engineers, AI platform engineers, and engineering leads evaluating a deterministic action control plane for autonomous agents and payment/tool side effects in a zero-login live sandbox before adopting the CLI/SDK (`npx @jpili/actguard init`).
- **Secondary Audience:** Security and compliance reviewers auditing four-eyes RBAC enforcement (`approver_id <> requester_id`), raw-body `HMAC-SHA256` replay bounds, crash-recovery state machines, and header-redacted OpenTelemetry traces.

## Product Purpose

ActGuard is a deterministic, fail-closed Action Control Plane that sits between autonomous agents or API callers and state-mutating side effects (such as payment refunds, webhook writes, and MCP tool calls). It guarantees at-most-once execution via PostgreSQL 16 lease fencing and idempotency keys, enforces four-eyes human approval in SQL, quarantines mid-flight crashes into `NEEDS_RECONCILIATION`, and exposes an interactive zero-login sandbox console for live falsification of concurrency races, forged signatures, privilege escalation, and tool-smuggling attempts. Success means an evaluator can inspect real PostgreSQL lock/ledger state in under 50ms, trigger deterministic chaos scenarios, inspect the exogenous oracle verdict and W3C trace waterfall, and adopt the OSS tool locally via `npx @jpili/actguard init` or `docker compose up`.

## Positioning

Unlike prompt-only agent guardrails or stateless approval wrappers, ActGuard enforces side-effect invariants at the database and protocol boundary: PostgreSQL `UNIQUE` idempotency keys, `lease_expires_at` fencing, `SELECT FOR UPDATE SKIP LOCKED`, SQL-level `CHECK (approver_id <> requester_id)`, raw-body constant-time `HMAC-SHA256` verification with +/-300s replay rejection, and MCP JSON-RPC `tools/call` interception with deterministic policy clamping. Optional ecosystem interfaces (`veriledger.v1` gRPC and `/internal/kafka-heartbeat`) are exposed as standalone integration contracts while ActGuard operates independently with zero external dependencies required.

## Operating Context

- **Zero-Login Live Evaluation Sandbox:** Evaluators load the static console immediately (`<50ms` static edge response) and switch sandbox roles (`viewer`, `operator`, `approver`) without authentication friction.
- **Cold-Start & Edge Budget Discipline:** Edge reads (`/api/snapshot`) use edge-cached `@neondatabase/serverless` HTTPS queries (`15s` TTL / `60s` SWR) without waking sleeping compute; `/healthz` probes compute readiness within 2s and surface a transparent `202 Accepted` warming-up state when sleeping; chaos mutations pass through per-IP rate limits (`6/60s/IP`), a strict global Durable Object gate (`30/60s`), `Sec-Fetch-Site: same-origin`, 16 KB body caps, and strict JSON validation.
- **Self-Serve OSS Adoption:** Evaluators copy verified `npx @jpili/actguard init` or `docker compose up` commands directly from the console; licensing is Apache-2.0, and commercial/managed edition details live exclusively in `README.md`/docs rather than the sandbox console UI.

## Capabilities and Constraints

- **Core Control Plane (Go PID 1 Supervisor):** `GOMEMLIMIT=140MiB`, `GOGC=50`, `<15ms` boot, `SIGTERM` graceful reaping, `pgxpool` PostgreSQL 16 engine (`IN_FLIGHT -> NEEDS_RECONCILIATION`, JSON-delta rollbacks, four-eyes RBAC), ConnectRPC/REST API, MCP JSON-RPC Streamable HTTP + `stdio` proxy (`tools/call` interception), raw-body `Stripe-Signature` `HMAC-SHA256` (`whsec_test_*` test-mode only), OAuth 2.0 / JWKS Bearer JWT + sandbox role switcher, constant-time `X-Origin-Secret` origin guard, concurrency semaphore (`max_inflight_chaos = 2`), and pure-HTTP dual OTel exporter (OTLP/HTTP + Neon `otel_spans` 5,000-row ring buffer with header redaction).
- **Interactive Chaos Presets & Oracle Verdict:** Supports 1-click deterministic chaos falsification (`20x Concurrent Duplicate Stripe Refund + Forged HMAC + RBAC Escalation`, `Mid-Flight Crash -> NEEDS_RECONCILIATION`, `MCP Tool-Smuggling Intercept`), transparent `202` warm-up progress, deterministic Exogenous Oracle Verdict panel, and interactive In-App W3C Trace Waterfall.
- **Constraints & Non-Goals:** Strictly `Apache-2.0` OSS; zero paid LLM runtime dependencies; strictly one-way link topology with zero outbound links to personal portfolios, freelance profiles, or unrelated domains; zero fabricated customers, logos, testimonials, or unverified production SLAs.
- **Deliberately Undecided:** Public deployment domains/hostnames remain unbound until final user-confirmed provisioning.

## Brand Commitments

- **Product Name:** `ActGuard` (`JPili/actguard`, npm scope `@jpili/actguard`)
- **License:** `Apache-2.0`
- **Voice:** Direct, dry, technically precise, verification-first; zero marketing hype, emojis, or invented claims.
- **Console Boundaries:** Strictly technical sandbox + self-serve OSS quickstart; no pricing tables or commercial sales banners inside the Console UI.

## Evidence on Hand

- Real live PostgreSQL 16 lock/ledger and `otel_spans` rows returned via `/api/snapshot` and `/api/*` endpoints.
- Deterministic automated falsification suites (`go test -race` 50x concurrency race suite, `Vitest` + Miniflare Worker/DO suite, `Playwright` E2E, `buf lint`, `tsc --strict`, `govulncheck`, `gitleaks`).
- Reproducible `benchmarks/` (`k6` + `go test -bench`) and architectural decision records (`docs/adr/001-004`).
- Absence notice: No third-party customer logos, testimonials, or historical production uptime SLAs exist; future work must never fabricate them.

## Product Principles

1. **Fail Closed at the Boundary:** Enforce idempotency, four-eyes RBAC, replay windows, origin secrets, and tool allowlists deterministically in SQL and server code, never in prompts or client state.
2. **Evidence Over Claims:** Every invariant shown in the console corresponds to verifiable database state, W3C trace spans, and an explicit exogenous oracle verdict.
3. **Zero-Friction Evaluation, Zero-Waste Idle:** Evaluators inspect real state in `<50ms` with no login wall while keeping idle compute asleep and edge/DB budgets strictly bounded.
4. **Standalone Core, Clean Contracts:** ActGuard runs end-to-end on its own while freezing clean Protobuf/ConnectRPC (`actguard.v1`, `veriledger.v1`) and webhook/Kafka hooks for optional ecosystem composition.

## Accessibility & Inclusion

- **Baseline Standard:** WCAG 2.1 AA across all console routes and interactive states.
- **Keyboard & Screen-Reader Parity:** Full keyboard navigation, visible focus management, semantic landmarks, and accessible live-region announcements for the sandbox role switcher, chaos preset triggers, `202` warm-up progress state, Exogenous Oracle Verdict panel, W3C Trace Waterfall, and copyable CLI snippets.
