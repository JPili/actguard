# ActGuard Benchmarks

This directory contains reproducible Go microbenchmarks and a `k6` HTTP load/chaos script. No synthetic or pre-recorded numbers are embedded here; run the commands below on your target environment to measure latency, allocations, and rate-limiter behavior directly.

## 1. Go Microbenchmarks

`benchmarks/bench_test.go` benchmarks the hot paths in `internal/store`, `internal/webhook`, and `internal/mcp` using `MemStore` so results isolate Go CPU and allocation overhead without network variance:

- `BenchmarkMemStoreSubmitIdempotentNew`: unique action creation throughput and allocations.
- `BenchmarkMemStoreSubmitIdempotentDuplicateParallel`: parallel contention on a shared `idempotency_key`.
- `BenchmarkMemStoreLeaseClaimComplete`: full state-machine lifecycle (`SubmitAction` -> `ApproveAction` -> `ClaimActionByID` -> `CompleteAction`).
- `BenchmarkStripeVerifySignature`: raw-body constant-time `HMAC-SHA256` signature and replay-window check.
- `BenchmarkStripeWebhookServeHTTPDuplicate`: repeated signed `POST /api/webhooks/stripe` delivery (`DUPLICATE` disposition).
- `BenchmarkMCPNormalizeToolNameClean` and `BenchmarkMCPNormalizeToolNameSmuggled`: tool-name normalization and zero-width smuggling rejection.
- `BenchmarkMCPHandleRPCReadAuto`: JSON-RPC `tools/call` dispatch for `orders.lookup`.

Run all Go benchmarks:

```bash
go test -v -bench=. -benchmem ./benchmarks/...
```

Run multiple samples for statistical comparison with `benchstat`:

```bash
go test -bench=. -benchmem -count=5 ./benchmarks/... | tee bench.txt
```

## 2. k6 HTTP Load and Chaos Verification

`benchmarks/k6-chaos-load.js` exercises:

1. `GET /api/snapshot` read-path latency and payload validity (`metrics` object present).
2. `POST /api/actions` idempotency contention (`k6-shared-refund-key`) alongside unique per-iteration actions.
3. `POST /api/chaos/run` (`concurrent_refund_hmac_rbac`, `concurrency=20`), asserting `verdict.passed === true` on `200 OK` while accepting `202 Accepted` (origin warming up) and `429 Too Many Requests` (edge `RL_IP` / `GlobalGateDO` or origin `max_inflight_chaos = 2` semaphore).

### Run Against Local Docker Compose or Go Origin

```bash
k6 run -e BASE_URL=http://127.0.0.1:8080 benchmarks/k6-chaos-load.js
```

If `ACTGUARD_ORIGIN_SECRET` is set on the Go origin:

```bash
k6 run \
  -e BASE_URL=http://127.0.0.1:8080 \
  -e ORIGIN_SECRET=your_origin_secret \
  benchmarks/k6-chaos-load.js
```

### Run Against Edge Worker

When targeting the Cloudflare Edge Worker, browser mutations are bounded to 6 requests/60s per IP (`RL_IP`) and 30 requests/60s globally (`GlobalGateDO`). Keep `K6_VUS` low or set `K6_RUN_CHAOS=false` to observe rate-limiter `429` behavior without exhausting free-tier budgets:

```bash
k6 run \
  -e BASE_URL=http://127.0.0.1:8787 \
  -e K6_VUS=1 \
  -e K6_DURATION=15s \
  -e K6_RUN_CHAOS=false \
  benchmarks/k6-chaos-load.js
```
