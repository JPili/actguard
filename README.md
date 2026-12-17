# ActGuard

**ActGuard** is a deterministic, fail-closed Action Control Plane for autonomous agent tool calls, webhooks, and state-mutating API side effects.

It enforces at-most-once execution via PostgreSQL 16 lease fencing and idempotency keys, isolates four-eyes human approval in SQL, quarantines mid-flight crashes into `NEEDS_RECONCILIATION`, verifies raw-body `HMAC-SHA256` webhooks, and intercepts Model Context Protocol (MCP) `tools/call` payloads before side effects execute.

**Live Verification Console:** https://actguard-console.stackproof-labs.workers.dev (zero-login interactive sandbox backed by Cloudflare Workers, Neon PostgreSQL 16, Render, and OpenTelemetry; cold origin wakes return `202 Accepted` while compute starts).

## Architecture

```mermaid
flowchart LR
    UI["Browser Console (web/out)"] -->|HTTPS / Same-Origin| Edge["Cloudflare Edge Worker (edge/)"]
    Edge -->|RL_IP 6/60s + GlobalGateDO 30/60s| Edge
    Edge -->|GET /api/snapshot via Neon HTTPS| PG[("PostgreSQL 16 / Neon")]
    Edge -->|X-Origin-Secret + OIDC / Sandbox| Go["Go Control Plane (PID 1 Supervisor, pgxpool, MCP, Stripe HMAC, OTel)"]
    SDK["SDK / CLI / MCP Clients"] -->|Bearer JWT + X-Origin-Secret| Go
    Go -->|ACID Leases, Outbox, otel_spans| PG
    Go -.->|Optional gRPC| VL["VeriLedger (veriledger.v1)"]
    Go -.->|Optional OTLP/HTTP| OTel["Tempo / OTLP Collector"]
```

## Core Guarantees

- **Idempotency and Lease Fencing:** `INSERT ... ON CONFLICT (idempotency_key) DO NOTHING` prevents duplicate submissions. Workers claim runnable rows (`QUEUED`, `APPROVED`) using `SELECT FOR UPDATE SKIP LOCKED` and fence completions on `WHERE id = $1 AND state = 'IN_FLIGHT' AND lease_owner = $2 AND attempt_count = $3`.

- **Crash Quarantine (`NEEDS_RECONCILIATION`):** Expired `IN_FLIGHT` leases are reaped to `NEEDS_RECONCILIATION` instead of blindly retried. Operators resolve ambiguous crashes explicitly via `COMMIT_EXTERNAL`, `ABORT_SAFE`, or stored JSON-delta rollbacks.

- **SQL-Enforced Four-Eyes RBAC:** PostgreSQL enforces `CHECK (approver_id IS NULL OR approver_id <> requester_id)` and `CHECK (state NOT IN ('APPROVED', 'REJECTED') OR approver_id IS NOT NULL)` alongside Go role enforcement (`viewer`, `operator`, `approver`).

- **Raw-Body Webhook Verification:** `POST /api/webhooks/stripe` hashes raw request bytes before JSON decoding, verifies `Stripe-Signature` in constant time, enforces a +/-300s timestamp window, and deduplicates events on `UNIQUE (provider, event_id)` with `payload_sha256` mismatch detection.

- **MCP Proxy and Smuggling Guard:** `POST /mcp` and `actguard mcp-proxy` normalize tool names, reject zero-width characters, control bytes, combining marks, and path separators with JSON-RPC `-32003 POLICY_TOOL_BLOCKED`, clamp dangerous verbs (`delete_`, `refund_`, `exec_`, `shell_`), and pause unapproved write calls with `-32004 APPROVAL_REQUIRED`.

- **Zero-Wake Edge Gate:** The Cloudflare Worker serves `/api/snapshot` from edge-cached Neon HTTPS queries (`15s` fresh TTL / `60s` SWR) without waking sleeping origin compute, returns `202 Accepted` during origin cold-start warm-up via `GlobalGateDO`, and enforces `Sec-Fetch-Site`, 16 KB body caps, `RL_IP`, and `GlobalGateDO` limits.

- **Fail-Closed Auth and Bounded Memory:** `ACTGUARD_SANDBOX_MODE` defaults to `false`, requiring `RS256`/`ES256` OIDC JWKS verification (`alg=none` and `HS*` rejected). The Go PID 1 binary runs with `GOMEMLIMIT=140MiB`, `GOGC=50`, `SIGTERM` request draining, and non-blocking dual OTLP/HTTP + `otel_spans` ring-buffer export.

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

Apache-2.0 (`LICENSE`).
