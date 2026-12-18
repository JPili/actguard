# ActGuard

[![CI](https://github.com/JPili/actguard/actions/workflows/ci.yml/badge.svg)](https://github.com/JPili/actguard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**ActGuard** is a deterministic, fail-closed Action Control Plane for autonomous agent tool calls, webhooks, and state-mutating API side effects.

It enforces at-most-once execution via PostgreSQL 16 lease fencing and idempotency keys, isolates four-eyes human approval in SQL, quarantines mid-flight crashes into `NEEDS_RECONCILIATION`, verifies raw-body `HMAC-SHA256` webhooks, and intercepts Model Context Protocol (MCP) `tools/call` payloads before side effects execute.

**Live Verification Console:** https://actguard-console.basespan.workers.dev (zero-login interactive sandbox backed by Cloudflare Workers, Neon PostgreSQL 16, Render, and OpenTelemetry; cold origin wakes return `202 Accepted` within 2.5s while compute starts).

## Distributed Verification Suite

| Repository | Scope | Live Sandbox |
| :--- | :--- | :--- |
| [`JPili/actguard`](https://github.com/JPili/actguard) | **Action Control Plane (Go PID 1 + Postgres 16 + MCP + Edge Gate)** - lease fencing, four-eyes SQL RBAC, raw-body Stripe HMAC, consolidated local gateway proxy, and sole `0 */12 * * *` Kafka heartbeat cron owner | [actguard-console.basespan.workers.dev](https://actguard-console.basespan.workers.dev) |
| [`JPili/veriledger`](https://github.com/JPili/veriledger) | **Double-Entry Financial Ledger (Rust + Tonic gRPC + Merkle Tree + Kafka)** - balanced journal entries, inclusion proofs, and Neon-to-Kafka tail re-hydrator | [veriledger-edge.basespan.workers.dev](https://veriledger-edge.basespan.workers.dev) |
| [`JPili/actguard-infra-chaos`](https://github.com/JPili/actguard-infra-chaos) | **Chaos Engine & Cloud IaC (FastAPI + Helm v3 + OpenTofu + kind)** - exogenous non-LLM oracles, consolidated 1-container Render topology (`<= 512 MB`), and Kubernetes pod-kill chaos CI | [actguard-infra-chaos-edge.basespan.workers.dev](https://actguard-infra-chaos-edge.basespan.workers.dev) |

## Architecture

```mermaid
flowchart LR
    UI["Browser Console (web/out)"] -->|HTTPS / Same-Origin| Edge["Cloudflare Edge Worker (edge/)"]
    Edge -->|RL_IP 6/60s + GlobalGateDO 30/60s| Edge
    Edge -->|GET /api/snapshot via Neon HTTPS| PG[("PostgreSQL 16 / Neon")]
    Edge -->|12h Cron: TLS ApiVersions v0 Probe| Kafka[("Managed Serverless Kafka")]
    Edge -->|X-Origin-Secret + <=2.5s timeout -> 202| Go["Go Control Plane (PID 1 Supervisor, pgxpool, MCP, Stripe HMAC, OTel)"]
    SDK["SDK / CLI / MCP Clients"] -->|Bearer JWT + X-Origin-Secret| Go
    Go -->|ACID Leases, Outbox, otel_spans| PG
    Go -.->|Optional h2c gRPC + /veriledger/* proxy| VL["VeriLedger (127.0.0.1:50051 / :8081)"]
    Go -.->|Optional lazy-spawn /v1/* proxy (5m idle reap)| Chaos["Chaos Engine (127.0.0.1:8082)"]
    Go -.->|Optional OTLP/HTTP| OTel["Tempo / OTLP Collector"]
```

## Core Guarantees

- **Idempotency and Lease Fencing:** `INSERT ... ON CONFLICT (idempotency_key) DO NOTHING` prevents duplicate submissions. Workers claim runnable rows (`QUEUED`, `APPROVED`) using `SELECT FOR UPDATE SKIP LOCKED` and fence completions on `WHERE id = $1 AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3`.

- **Crash Quarantine (`NEEDS_RECONCILIATION`):** Expired `IN_FLIGHT` leases are reaped to `NEEDS_RECONCILIATION` instead of blindly retried. Operators resolve ambiguous crashes explicitly via `COMMIT_EXTERNAL`, `ABORT_SAFE`, or stored JSON-delta rollbacks.

- **SQL-Enforced Four-Eyes RBAC:** PostgreSQL enforces `CHECK (approver_id IS NULL OR approver_id <> requester_id)` and `CHECK (state NOT IN ('APPROVED', 'REJECTED') OR approver_id IS NOT NULL)` alongside Go role enforcement (`viewer`, `operator`, `approver`).

- **Raw-Body Webhook Verification:** `POST /api/webhooks/stripe` hashes raw request bytes before JSON decoding, verifies `Stripe-Signature` in constant time, enforces a +/-300s timestamp window, and deduplicates events on `UNIQUE (provider, event_id)` with `payload_sha256` mismatch detection.

- **MCP Proxy and Smuggling Guard:** `POST /mcp` and `actguard mcp-proxy` normalize tool names, reject zero-width characters, control bytes, combining marks, and path separators with JSON-RPC `-32003 POLICY_TOOL_BLOCKED`, clamp dangerous verbs (`delete_`, `refund_`, `exec_`, `shell_`), and pause unapproved write calls with `-32004 APPROVAL_REQUIRED`.

- **Zero-Wake Edge Gate & Single-Cron Ownership:** The Cloudflare Worker serves `/api/snapshot` from edge-cached Neon HTTPS queries (`15s` fresh TTL / `60s` SWR) without waking sleeping origin compute, caps every origin fetch at `<= 2500ms` (`202 Accepted` warm-up via `GlobalGateDO`), enforces `Sec-Fetch-Site` + `Origin`, 16 KB streaming body caps, `415` media-type checks, `RL_IP`, and `GlobalGateDO` limits, and owns the suite's sole `0 */12 * * *` Cron for Neon snapshot refresh and provider-agnostic TCP/TLS Kafka `ApiVersions v0` broker probing (`KAFKA_BOOTSTRAP_SERVERS`, e.g., `ntail.io`, with optional legacy provider fallback).

- **Fail-Closed Auth, Consolidated PID 1 Gateway, and Bounded Memory:** `ACTGUARD_SANDBOX_MODE` defaults to `false`, requiring `RS256`/`ES256` OIDC JWKS verification (`alg=none` and `HS*` rejected). Constant-time `X-Origin-Secret` protects all non-`/healthz` routes while `GET /healthz` returns instant in-memory `200 OK` (`0` Neon/Kafka queries). The Go PID 1 binary runs with `GOMEMLIMIT=140MiB`, `GOGC=50`, `SIGTERM` request draining, W3C `traceparent` h2c gRPC propagation to `veriledger.v1`, optional `/veriledger/*` and lazy-spawned idle-reaped `/v1/*` local reverse-proxy routing for consolidated single-container deployments, and non-blocking dual OTLP/HTTP + `otel_spans` ring-buffer export.

## Quickstart

### 1. Initialize Project Config (`@jpili/actguard`)

```bash
npx @jpili/actguard init
```

This generates `actguard.config.json`, `mcp-policies.json`, and `.env.example` (with test-only placeholder secrets such as `whsec_test_placeholder_change_me`).

### 2. Run Locally with Docker Compose

Start PostgreSQL 16 (initialized with `migrations/001_init.up.sql`) and the Go control plane in sandbox evaluation mode:

```bash
docker compose up --build
```

Verify control-plane health and run a deterministic chaos preset:

```bash
curl -sS http://127.0.0.1:8080/healthz
curl -sS -X POST http://127.0.0.1:8080/api/chaos/run \
  -H 'Content-Type: application/json' \
  -H 'X-Sandbox-Role: operator' \
  -d '{"preset":"concurrent_refund_hmac_rbac","concurrency":20}'
```

### 3. Local Go Control Plane and Edge Worker

Apply `migrations/001_init.up.sql` to your PostgreSQL 16 instance, then run the Go binary directly:

```bash
export ACTGUARD_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/actguard?sslmode=disable"
export ACTGUARD_SANDBOX_MODE="true"
export ACTGUARD_STRIPE_WEBHOOK_SECRET="whsec_test_placeholder_change_me"
go run ./cmd/actguard serve
```

Build the static console and test the Cloudflare Edge Worker locally:

```bash
npm ci
npm --prefix web run build
npm --prefix edge run test
```

## Editions and Deployment Options

| Edition | Monthly Price | Target Topology | Included Capabilities |
| :--- | :--- | :--- | :--- |
| **OSS Self-Hosted (Apache-2.0)** | `$0` | Single-binary Go + PostgreSQL 16 + optional Cloudflare Worker | Full control plane, SQL lease fencing, four-eyes RBAC, MCP proxy, Stripe HMAC guard, ConnectRPC/REST API, static console, Docker Compose, GitHub Action |
| **Managed Control Plane** | `$49 - $299/mo` | Multi-tenant managed Postgres + edge PoP gateway | Automated schema upgrades, managed OIDC/JWKS tenant isolation, OTLP trace retention beyond the 5,000-row ring buffer, team RBAC audit exports |
| **Dedicated Cluster** | `$750 - $2,500/mo` | Isolated single-tenant VPC / dedicated region | Dedicated PostgreSQL primary/replica, custom OIDC & KMS signing policies, private peering for `veriledger.v1` and OTLP collectors |

## Verification and Documentation

The CI pipeline (`.github/workflows/ci.yml`) enforces:

- **Contracts and Migrations:** `buf lint`, `buf breaking` against `origin/main^`, and `001_init.up.sql` -> `001_init.down.sql` -> `001_init.up.sql` PostgreSQL 16 idempotency.
- **Go Control Plane:** `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` (including the 50x PostgreSQL 16 concurrency race suite), `TestMemoryRSSBudget`, `golangci-lint`, `govulncheck ./...`, and `go test -bench=. -benchmem ./benchmarks/...`.
- **TypeScript and Edge:** Strict `tsc --noEmit` and `vitest` across `packages/sdk`, `packages/cli`, `action`, and `edge` (Miniflare Workers + Durable Objects), plus `npm pack --dry-run`.
- **Web E2E and Security:** Next.js static export (`web/out/`), Playwright E2E suite, `gitleaks`, and `trivy` filesystem and distroless container scans.

Further reading:

- [Architecture Decision Records (`docs/adr/`)](docs/adr/001-postgres-lease-fencing.md)
- [Known Limitations and Non-Goals (`docs/KNOWN_LIMITATIONS.md`)](docs/KNOWN_LIMITATIONS.md)
- [Reproducible Benchmarks (`benchmarks/README.md`)](benchmarks/README.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
