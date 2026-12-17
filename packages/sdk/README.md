# @jpili/actguard-sdk

Strict TypeScript SDK for [ActGuard](https://github.com/JPili/actguard), a deterministic, fail-closed Action Control Plane with PostgreSQL 16 lease fencing, SQL-enforced four-eyes RBAC, raw-body Stripe HMAC verification, and Model Context Protocol (MCP) `tools/call` interception.

Live interactive sandbox: https://actguard-console.stackproof-labs.workers.dev

## Install

```bash
npm install @jpili/actguard-sdk
```

Requires Node.js `>= 20.0.0`.

## Quickstart

```ts
import { ActGuardClient } from "@jpili/actguard-sdk";

const client = new ActGuardClient({
  baseUrl: "http://127.0.0.1:8080",
  sandboxRole: "operator",
});

const action = await client.submitAction({
  idempotencyKey: "refund-ord-1001",
  actionType: "stripe.refund",
  targetResource: "ch_test_1001",
  amountCents: 4900,
  currency: "USD",
  payloadJson: JSON.stringify({ reason: "requested_by_customer" }),
});
```

## Included Exports

- `ActGuardClient`: ConnectRPC and REST client for action submission, four-eyes approval/rejection, crash reconciliation, JSON-delta rollback, and chaos presets.
- Generated Protobuf v3 contracts (`actguard.v1`, `veriledger.v1`).
- MCP JSON-RPC tool-call client helpers and Stripe `HMAC-SHA256` webhook signing/verification helpers.

## License

Apache-2.0. See [LICENSE](LICENSE) and [JPili/actguard](https://github.com/JPili/actguard).
