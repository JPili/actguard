# @jpili/actguard

CLI and Model Context Protocol (MCP) `stdio` proxy for [ActGuard](https://github.com/JPili/actguard), a deterministic, fail-closed Action Control Plane with PostgreSQL 16 lease fencing, four-eyes RBAC, and raw-body Stripe HMAC verification.

Live interactive sandbox: https://actguard-console.stackproof-labs.workers.dev

## Quickstart

Initialize `actguard.config.json`, `mcp-policies.json`, and `.env.example` in your project:

```bash
npx @jpili/actguard init
```

Requires Node.js `>= 20.0.0`.

## Commands

- `npx @jpili/actguard init [--dir .] [--force]`: Scaffold starter configuration, default MCP tool policies (`READ_AUTO`, `WRITE_APPROVAL_REQUIRED`, `BLOCKED`), and test-only `.env.example`.
- `npx @jpili/actguard mcp-proxy --url <http://127.0.0.1:8080/mcp> [--role operator]`: Bridge local MCP `stdio` JSON-RPC 2.0 clients to a running ActGuard Streamable HTTP `/mcp` control plane endpoint.
- `npx @jpili/actguard status --url <https://actguard-console.stackproof-labs.workers.dev> [--json]`: Display live ActGuard snapshot metrics.

## Documentation and Source

- Repository and Docker Compose quickstart: https://github.com/JPili/actguard
- Live Verification Console: https://actguard-console.stackproof-labs.workers.dev

## License

Apache-2.0. See [LICENSE](LICENSE) and [JPili/actguard](https://github.com/JPili/actguard).
