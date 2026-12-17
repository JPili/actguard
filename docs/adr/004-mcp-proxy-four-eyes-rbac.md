# ADR 004: MCP Tool-Call Proxy, Verb Clamping, and SQL Four-Eyes RBAC

- Status: Accepted
- Date: 2026-12-17
- Scope: `internal/mcp`, `internal/auth`, `migrations/001_init.up.sql`

## Context

LLM agents invoke tools over Model Context Protocol (MCP) transports (`stdio` and Streamable HTTP). Attackers or malfunctioning prompts can attempt tool-name smuggling (inserting zero-width Unicode characters, control bytes, or path separators to bypass naive string allowlists) or self-approve state-mutating actions by reusing the requester identity as approver.

## Decision

ActGuard enforces defense-in-depth across the MCP proxy, authentication middleware, and PostgreSQL schema:

1. **Tool-Name Normalization and Smuggling Detection:**
   Every incoming `tools/call` name is normalized by stripping/inspecting ASCII control bytes (`< 0x20`, `0x7f`), zero-width characters (`U+200B..U+200D`, `U+FEFF`), combining marks, and path separators. Any discrepancy between the raw and normalized tool name is immediately rejected with JSON-RPC `-32003 POLICY_TOOL_BLOCKED` and zero upstream dispatch.
2. **Deterministic Policy Lookup and Verb Clamping:**
   Tool names are matched against `mcp_policies` and passed through a deterministic verb classifier: prefixes such as `delete_`, `drop_`, `refund_`, `transfer_`, `exec_`, and `shell_` can never resolve to `READ_AUTO` and are clamped to `WRITE_APPROVAL_REQUIRED` or `BLOCKED`. Unapproved write calls insert a `PENDING_APPROVAL` row and return JSON-RPC `-32004 APPROVAL_REQUIRED` with the `action_id`.
3. **Fail-Closed Auth and Four-Eyes RBAC:**
   In default mode (`ACTGUARD_SANDBOX_MODE=false`), `X-Sandbox-Role` and `X-Actor-Id` headers are ignored and `Authorization: Bearer <jwt>` is verified against `RS256`/`ES256` JWKS keys (`alg=none` and `HS*` rejected). Both Go handlers and PostgreSQL enforce four-eyes separation unconditionally:
   - `CONSTRAINT chk_four_eyes_rbac CHECK (approver_id IS NULL OR approver_id <> requester_id)`
   - `CONSTRAINT chk_approved_has_approver CHECK (state NOT IN ('APPROVED', 'REJECTED') OR approver_id IS NOT NULL)`

## Consequences

- **Positive:** Tool-smuggling payloads and self-approval privilege escalations are rejected deterministically at both the application and SQL constraint layers.
- **Negative:** New read-only MCP tools must be explicitly seeded or configured in `mcp_policies` before agents can auto-execute them.
