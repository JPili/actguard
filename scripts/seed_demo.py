#!/usr/bin/env python3
"""Idempotent zero-PII baseline seed script for ActGuard (neon-actguard, D1).

Uses pure Python 3.12 stdlib against Neon's HTTPS /sql endpoint.
Run with --dry-run (default offline verification) or --apply (Neon production write).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


TENANT_ID = "sandbox"
VALID_ACTION_STATES = frozenset({
    "QUEUED",
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "IN_FLIGHT",
    "COMPLETED",
    "FAILED",
    "NEEDS_RECONCILIATION",
    "ROLLED_BACK",
})
VALID_RISK_TIERS = frozenset({
    "READ_AUTO",
    "WRITE_APPROVAL_REQUIRED",
    "BLOCKED",
})
VALID_OUTBOX_STATUSES = frozenset({"PENDING", "PUBLISHED", "DEAD_LETTER"})

ACTIONS: list[dict[str, Any]] = [
    {
        "id": "00000000-0000-4000-8000-000000000101",
        "idempotency_key": "seed-act-001",
        "tenant_id": TENANT_ID,
        "action_type": "stripe.refund",
        "target_resource": "ch_sandbox_ord_401",
        "payload": {
            "charge_id": "ch_sandbox_ord_401",
            "amount_cents": 14500,
            "currency": "USD",
            "reason": "requested_by_customer",
        },
        "rollback_delta": {
            "refund_reversed": False,
            "amount_cents": 14500,
        },
        "amount_cents": 14500,
        "currency": "USD",
        "state": "COMPLETED",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "agent-planner",
        "approver_id": "approver-lead",
        "attempt_count": 1,
        "external_ref_id": "re_sandbox_401",
        "last_error": None,
        "trace_id": "10000000000000000000000000000101",
        "created_at": "2026-12-20T09:00:00Z",
        "updated_at": "2026-12-20T09:00:04Z",
        "completed_at": "2026-12-20T09:00:04Z",
        "transitions": [
            (None, "PENDING_APPROVAL", "agent-planner", "submitted"),
            ("PENDING_APPROVAL", "APPROVED", "approver-lead", "four-eyes approved"),
            ("APPROVED", "IN_FLIGHT", "actguard-worker-1", "lease_claimed"),
            ("IN_FLIGHT", "COMPLETED", "actguard-worker-1", "completed"),
        ],
        "outbox": {
            "topic": "actguard.actions",
            "event_type": "action.completed",
            "status": "PUBLISHED",
            "attempts": 1,
            "published_at": "2026-12-20T09:00:04Z",
        },
    },
    {
        "id": "00000000-0000-4000-8000-000000000102",
        "idempotency_key": "seed-act-002",
        "tenant_id": TENANT_ID,
        "action_type": "orders.cancel",
        "target_resource": "ord_sandbox_782",
        "payload": {
            "order_id": "ord_sandbox_782",
            "reason": "duplicate_fulfillment_prevented",
        },
        "rollback_delta": {
            "order_restored": False,
            "amount_cents": 8900,
        },
        "amount_cents": 8900,
        "currency": "EUR",
        "state": "COMPLETED",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "agent-ops",
        "approver_id": "approver-lead",
        "attempt_count": 1,
        "external_ref_id": "cancel_sandbox_782",
        "last_error": None,
        "trace_id": "10000000000000000000000000000102",
        "created_at": "2026-12-20T09:10:00Z",
        "updated_at": "2026-12-20T09:10:03Z",
        "completed_at": "2026-12-20T09:10:03Z",
        "transitions": [
            (None, "PENDING_APPROVAL", "agent-ops", "submitted"),
            ("PENDING_APPROVAL", "APPROVED", "approver-lead", "four-eyes approved"),
            ("APPROVED", "IN_FLIGHT", "actguard-worker-1", "lease_claimed"),
            ("IN_FLIGHT", "COMPLETED", "actguard-worker-1", "completed"),
        ],
        "outbox": {
            "topic": "actguard.actions",
            "event_type": "action.completed",
            "status": "PUBLISHED",
            "attempts": 1,
            "published_at": "2026-12-20T09:10:03Z",
        },
    },
    {
        "id": "00000000-0000-4000-8000-000000000103",
        "idempotency_key": "seed-act-003",
        "tenant_id": TENANT_ID,
        "action_type": "stripe.refund",
        "target_resource": "ch_sandbox_ord_915",
        "payload": {
            "charge_id": "ch_sandbox_ord_915",
            "amount_cents": 24900,
            "currency": "USD",
            "reason": "sla_credit_pending_review",
        },
        "rollback_delta": None,
        "amount_cents": 24900,
        "currency": "USD",
        "state": "PENDING_APPROVAL",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "sandbox-operator",
        "approver_id": None,
        "attempt_count": 0,
        "external_ref_id": None,
        "last_error": None,
        "trace_id": "10000000000000000000000000000103",
        "created_at": "2026-12-20T09:20:00Z",
        "updated_at": "2026-12-20T09:20:00Z",
        "completed_at": None,
        "transitions": [
            (None, "PENDING_APPROVAL", "sandbox-operator", "submitted"),
        ],
        "outbox": None,
    },
    {
        "id": "00000000-0000-4000-8000-000000000104",
        "idempotency_key": "seed-act-004",
        "tenant_id": TENANT_ID,
        "action_type": "orders.cancel",
        "target_resource": "ord_sandbox_918",
        "payload": {
            "order_id": "ord_sandbox_918",
            "reason": "awaiting_four_eyes_signoff",
        },
        "rollback_delta": None,
        "amount_cents": 12000,
        "currency": "CHF",
        "state": "PENDING_APPROVAL",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "sandbox-approver",
        "approver_id": None,
        "attempt_count": 0,
        "external_ref_id": None,
        "last_error": None,
        "trace_id": "10000000000000000000000000000104",
        "created_at": "2026-12-20T09:25:00Z",
        "updated_at": "2026-12-20T09:25:00Z",
        "completed_at": None,
        "transitions": [
            (None, "PENDING_APPROVAL", "sandbox-approver", "submitted"),
        ],
        "outbox": None,
    },
    {
        "id": "00000000-0000-4000-8000-000000000105",
        "idempotency_key": "seed-act-005",
        "tenant_id": TENANT_ID,
        "action_type": "stripe.refund",
        "target_resource": "ch_sandbox_ord_604",
        "payload": {
            "charge_id": "ch_sandbox_ord_604",
            "amount_cents": 47500,
            "currency": "USD",
            "reason": "partial_shipment_adjustment",
        },
        "rollback_delta": None,
        "amount_cents": 47500,
        "currency": "USD",
        "state": "NEEDS_RECONCILIATION",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "agent-ops",
        "approver_id": "approver-lead",
        "attempt_count": 1,
        "external_ref_id": None,
        "last_error": "lease_expired_mid_flight: downstream timeout after external call",
        "trace_id": "10000000000000000000000000000105",
        "created_at": "2026-12-20T09:15:00Z",
        "updated_at": "2026-12-20T09:15:35Z",
        "completed_at": None,
        "transitions": [
            (None, "PENDING_APPROVAL", "agent-ops", "submitted"),
            ("PENDING_APPROVAL", "APPROVED", "approver-lead", "four-eyes approved"),
            ("APPROVED", "IN_FLIGHT", "actguard-worker-1", "lease_claimed"),
            (
                "IN_FLIGHT",
                "NEEDS_RECONCILIATION",
                "lazy-reaper",
                "lease_expired_mid_flight: downstream timeout after external call",
            ),
        ],
        "outbox": None,
    },
    {
        "id": "00000000-0000-4000-8000-000000000106",
        "idempotency_key": "seed-act-006",
        "tenant_id": TENANT_ID,
        "action_type": "stripe.refund",
        "target_resource": "ch_sandbox_ord_309",
        "payload": {
            "charge_id": "ch_sandbox_ord_309",
            "amount_cents": 99900,
            "currency": "USD",
            "reason": "policy_threshold_exceeded",
        },
        "rollback_delta": None,
        "amount_cents": 99900,
        "currency": "USD",
        "state": "REJECTED",
        "risk_tier": "WRITE_APPROVAL_REQUIRED",
        "requester_id": "agent-planner",
        "approver_id": "approver-lead",
        "attempt_count": 0,
        "external_ref_id": None,
        "last_error": None,
        "trace_id": "10000000000000000000000000000106",
        "created_at": "2026-12-20T09:05:00Z",
        "updated_at": "2026-12-20T09:05:02Z",
        "completed_at": None,
        "transitions": [
            (None, "PENDING_APPROVAL", "agent-planner", "submitted"),
            ("PENDING_APPROVAL", "REJECTED", "approver-lead", "rejected by four-eyes policy"),
        ],
        "outbox": {
            "topic": "actguard.actions",
            "event_type": "action.rejected",
            "status": "PUBLISHED",
            "attempts": 1,
            "published_at": "2026-12-20T09:05:02Z",
        },
    },
]

OTEL_SPANS: list[dict[str, Any]] = [
    {
        "trace_id": "10000000000000000000000000000101",
        "span_id": "0000000000000101",
        "parent_span_id": "",
        "name": "api.submit_action",
        "service_name": "actguard-api",
        "status_code": "OK",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000101",
            "action.type": "stripe.refund",
            "http.authorization": "[REDACTED]",
        },
        "start_time_ns": 1766221200000000000,
        "duration_ns": 1850000,
    },
    {
        "trace_id": "10000000000000000000000000000101",
        "span_id": "0000000000000102",
        "parent_span_id": "0000000000000101",
        "name": "worker.execute_refund",
        "service_name": "actguard-worker",
        "status_code": "OK",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000101",
            "external_ref_id": "re_sandbox_401",
        },
        "start_time_ns": 1766221200002500000,
        "duration_ns": 4200000,
    },
    {
        "trace_id": "10000000000000000000000000000102",
        "span_id": "0000000000000201",
        "parent_span_id": "",
        "name": "mcp.tools_call",
        "service_name": "actguard-mcp",
        "status_code": "OK",
        "attributes": {
            "mcp.tool": "orders.cancel",
            "policy.tier": "WRITE_APPROVAL_REQUIRED",
        },
        "start_time_ns": 1766221800000000000,
        "duration_ns": 1420000,
    },
    {
        "trace_id": "10000000000000000000000000000102",
        "span_id": "0000000000000202",
        "parent_span_id": "0000000000000201",
        "name": "worker.cancel_order",
        "service_name": "actguard-worker",
        "status_code": "OK",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000102",
            "currency": "EUR",
        },
        "start_time_ns": 1766221800002000000,
        "duration_ns": 2950000,
    },
    {
        "trace_id": "10000000000000000000000000000103",
        "span_id": "0000000000000301",
        "parent_span_id": "",
        "name": "stripe.webhook.verify",
        "service_name": "stripe-webhook",
        "status_code": "OK",
        "attributes": {
            "webhook.provider": "stripe",
            "stripe-signature": "[REDACTED]",
            "disposition": "ACCEPTED",
        },
        "start_time_ns": 1766222400000000000,
        "duration_ns": 980000,
    },
    {
        "trace_id": "10000000000000000000000000000105",
        "span_id": "0000000000000501",
        "parent_span_id": "",
        "name": "worker.claim_lease",
        "service_name": "actguard-worker",
        "status_code": "OK",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000105",
            "attempt": 1,
        },
        "start_time_ns": 1766222100000000000,
        "duration_ns": 1100000,
    },
    {
        "trace_id": "10000000000000000000000000000105",
        "span_id": "0000000000000502",
        "parent_span_id": "0000000000000501",
        "name": "reaper.quarantine_expired_lease",
        "service_name": "actguard-api",
        "status_code": "ERROR",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000105",
            "target_state": "NEEDS_RECONCILIATION",
        },
        "start_time_ns": 1766222135000000000,
        "duration_ns": 1640000,
    },
    {
        "trace_id": "10000000000000000000000000000106",
        "span_id": "0000000000000601",
        "parent_span_id": "",
        "name": "api.reject_action",
        "service_name": "actguard-api",
        "status_code": "OK",
        "attributes": {
            "action.id": "00000000-0000-4000-8000-000000000106",
            "approver_id": "approver-lead",
        },
        "start_time_ns": 1766221502000000000,
        "duration_ns": 890000,
    },
    {
        "trace_id": "10000000000000000000000000000201",
        "span_id": "0000000000000701",
        "parent_span_id": "",
        "name": "chaos.run.concurrent_refund_hmac_rbac",
        "service_name": "actguard-api",
        "status_code": "OK",
        "attributes": {
            "chaos.preset": "concurrent_refund_hmac_rbac",
            "chaos.passed": True,
        },
        "start_time_ns": 1766222700000000000,
        "duration_ns": 42000000,
    },
]

CHAOS_RUN: dict[str, Any] = {
    "id": "00000000-0000-4000-8000-000000000201",
    "preset": "concurrent_refund_hmac_rbac",
    "trace_id": "10000000000000000000000000000201",
    "passed": True,
    "verdict": {
        "passed": True,
        "summary": "4/4 boundary checks passed under 20x concurrency",
        "checks": [
            {
                "name": "concurrent_idempotency_1_created",
                "passed": True,
                "expected": "1 created, 19 deduplicated",
                "actual": "1 created, 19 deduplicated",
            },
            {
                "name": "forged_stripe_hmac_rejected_401",
                "passed": True,
                "expected": "401",
                "actual": "401",
            },
            {
                "name": "expired_stripe_timestamp_rejected_401",
                "passed": True,
                "expected": "401",
                "actual": "401",
            },
            {
                "name": "four_eyes_same_actor_blocked",
                "passed": True,
                "expected": "ErrFourEyesViolation",
                "actual": "four_eyes_violation",
            },
        ],
    },
    "duration_ms": 42,
    "created_at": "2026-12-20T09:25:00Z",
}


@dataclass(frozen=True)
class NeonConfig:
    endpoint: str
    connection_string: str | None
    auth_header: str | None = None


def is_disallowed_host(hostname: str) -> bool:
    host = hostname.strip().lower()
    if not host:
        return True
    if host in {"localhost", "0.0.0.0", "::1", "[::1]", "::", "[::]"} or host.endswith(".localhost"):
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return True
    if ":" in host or host.startswith("["):
        return True
    return False


def resolve_neon_config() -> NeonConfig:
    raw_http = (os.environ.get("NEON_HTTP_URL") or "").strip()
    raw_db = (os.environ.get("NEON_DATABASE_URL") or os.environ.get("DATABASE_URL") or "").strip()

    if raw_http:
        parsed = urllib.parse.urlparse(raw_http)
        if parsed.scheme != "https" or not parsed.hostname or is_disallowed_host(parsed.hostname):
            raise ValueError("NEON_HTTP_URL must be a public https:// Neon /sql endpoint")
        auth_header = None
        if parsed.username or parsed.password:
            import base64

            user = urllib.parse.unquote(parsed.username or "")
            pw = urllib.parse.unquote(parsed.password or "")
            token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            auth_header = f"Basic {token}"
        clean_netloc = parsed.hostname
        if parsed.port:
            clean_netloc = f"{clean_netloc}:{parsed.port}"
        endpoint = urllib.parse.urlunparse((parsed.scheme, clean_netloc, parsed.path or "/sql", "", parsed.query, ""))
        return NeonConfig(endpoint=endpoint, connection_string=raw_db or None, auth_header=auth_header)

    if raw_db:
        parsed = urllib.parse.urlparse(raw_db)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname or is_disallowed_host(parsed.hostname):
            raise ValueError("NEON_DATABASE_URL / DATABASE_URL must be a public postgres:// or postgresql:// URL")
        return NeonConfig(endpoint=f"https://{parsed.hostname}/sql", connection_string=raw_db)

    raise ValueError("Missing NEON_DATABASE_URL / DATABASE_URL (or NEON_HTTP_URL) in environment")


def validate_seed_dataset() -> None:
    if len(ACTIONS) != 6:
        raise AssertionError(f"expected 6 actions, got {len(ACTIONS)}")
    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    for act in ACTIONS:
        aid = act["id"]
        key = act["idempotency_key"]
        assert aid not in seen_ids, f"duplicate action id: {aid}"
        assert key not in seen_keys, f"duplicate idempotency_key: {key}"
        seen_ids.add(aid)
        seen_keys.add(key)

        assert act["tenant_id"] == TENANT_ID
        assert act["amount_cents"] >= 0, f"{key}: amount_cents < 0"
        assert act["attempt_count"] >= 0, f"{key}: attempt_count < 0"
        assert act["state"] in VALID_ACTION_STATES, f"{key}: invalid state {act['state']}"
        assert act["risk_tier"] in VALID_RISK_TIERS, f"{key}: invalid risk_tier {act['risk_tier']}"
        # chk_four_eyes_rbac
        assert act["approver_id"] is None or act["approver_id"] != act["requester_id"], (
            f"{key}: violates chk_four_eyes_rbac"
        )
        # chk_approved_has_approver
        if act["state"] in {"APPROVED", "REJECTED"}:
            assert act["approver_id"] is not None, f"{key}: violates chk_approved_has_approver"

        if act["outbox"] is not None:
            assert act["outbox"]["status"] in VALID_OUTBOX_STATUSES

    assert 8 <= len(OTEL_SPANS) <= 10, f"expected 8..10 otel_spans, got {len(OTEL_SPANS)}"
    seen_spans: set[tuple[str, str]] = set()
    for sp in OTEL_SPANS:
        assert len(sp["trace_id"]) == 32 and int(sp["trace_id"], 16) >= 0
        assert len(sp["span_id"]) == 16 and int(sp["span_id"], 16) >= 0
        assert sp["duration_ns"] >= 0
        pair = (sp["trace_id"], sp["span_id"])
        assert pair not in seen_spans, f"duplicate span pair: {pair}"
        seen_spans.add(pair)

    assert CHAOS_RUN["duration_ms"] >= 0
    assert CHAOS_RUN["passed"] is True
    assert CHAOS_RUN["verdict"]["passed"] is True


def build_queries() -> list[dict[str, Any]]:
    queries: list[dict[str, Any]] = []

    for act in ACTIONS:
        payload_json = json.dumps(act["payload"], separators=(",", ":"), sort_keys=True)
        rollback_json = (
            json.dumps(act["rollback_delta"], separators=(",", ":"), sort_keys=True)
            if act["rollback_delta"] is not None
            else None
        )
        queries.append({
            "query": (
                "INSERT INTO actions ("
                "  id, idempotency_key, tenant_id, action_type, target_resource, payload, rollback_delta,"
                "  amount_cents, currency, state, risk_tier, requester_id, approver_id, attempt_count,"
                "  external_ref_id, last_error, trace_id, created_at, updated_at, completed_at"
                ") VALUES ("
                "  $1::uuid, $2, $3, $4, $5, $6::jsonb, $7::jsonb,"
                "  $8, $9, $10, $11, $12, $13, $14,"
                "  $15, $16, $17, $18::timestamptz, $19::timestamptz, $20::timestamptz"
                ") ON CONFLICT DO NOTHING"
            ),
            "params": [
                act["id"],
                act["idempotency_key"],
                act["tenant_id"],
                act["action_type"],
                act["target_resource"],
                payload_json,
                rollback_json,
                act["amount_cents"],
                act["currency"],
                act["state"],
                act["risk_tier"],
                act["requester_id"],
                act["approver_id"],
                act["attempt_count"],
                act["external_ref_id"],
                act["last_error"],
                act["trace_id"],
                act["created_at"],
                act["updated_at"],
                act["completed_at"],
            ],
        })

        for idx, (from_state, to_state, actor_id, reason) in enumerate(act["transitions"]):
            queries.append({
                "query": (
                    "INSERT INTO action_transitions ("
                    "  action_id, from_state, to_state, actor_id, reason, trace_id, created_at"
                    ") "
                    "SELECT $1::uuid, $2, $3, $4, $5, $6, $7::timestamptz "
                    "WHERE NOT EXISTS ("
                    "  SELECT 1 FROM action_transitions WHERE action_id = $1::uuid AND to_state = $3"
                    ")"
                ),
                "params": [
                    act["id"],
                    from_state,
                    to_state,
                    actor_id,
                    reason,
                    act["trace_id"],
                    act["created_at"] if idx == 0 else act["updated_at"],
                ],
            })

        outbox = act["outbox"]
        if outbox is not None:
            queries.append({
                "query": (
                    "INSERT INTO outbox_events ("
                    "  aggregate_id, topic, event_type, payload, status, attempts, published_at, created_at"
                    ") "
                    "SELECT $1::uuid, $2, $3, $4::jsonb, $5, $6, $7::timestamptz, $7::timestamptz "
                    "WHERE NOT EXISTS ("
                    "  SELECT 1 FROM outbox_events WHERE aggregate_id = $1::uuid AND event_type = $3"
                    ")"
                ),
                "params": [
                    act["id"],
                    outbox["topic"],
                    outbox["event_type"],
                    payload_json,
                    outbox["status"],
                    outbox["attempts"],
                    outbox["published_at"],
                ],
            })

    for sp in OTEL_SPANS:
        attrs_json = json.dumps(sp["attributes"], separators=(",", ":"), sort_keys=True)
        queries.append({
            "query": (
                "INSERT INTO otel_spans ("
                "  trace_id, span_id, parent_span_id, name, service_name, status_code,"
                "  attributes, start_time_ns, duration_ns"
                ") VALUES ("
                "  $1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9"
                ") ON CONFLICT (trace_id, span_id) DO NOTHING"
            ),
            "params": [
                sp["trace_id"],
                sp["span_id"],
                sp["parent_span_id"],
                sp["name"],
                sp["service_name"],
                sp["status_code"],
                attrs_json,
                sp["start_time_ns"],
                sp["duration_ns"],
            ],
        })

    verdict_json = json.dumps(CHAOS_RUN["verdict"], separators=(",", ":"), sort_keys=False)
    queries.append({
        "query": (
            "INSERT INTO chaos_runs ("
            "  id, preset, trace_id, passed, verdict, duration_ms, created_at"
            ") VALUES ("
            "  $1::uuid, $2, $3, $4, $5::jsonb, $6, $7::timestamptz"
            ") ON CONFLICT (id) DO NOTHING"
        ),
        "params": [
            CHAOS_RUN["id"],
            CHAOS_RUN["preset"],
            CHAOS_RUN["trace_id"],
            CHAOS_RUN["passed"],
            verdict_json,
            CHAOS_RUN["duration_ms"],
            CHAOS_RUN["created_at"],
        ],
    })

    return queries


def post_neon_transaction(cfg: NeonConfig, queries: list[dict[str, Any]]) -> dict[str, Any]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Neon-Array-Mode": "false",
        "Neon-Raw-Text-Output": "false",
    }
    if cfg.connection_string:
        headers["Neon-Connection-String"] = cfg.connection_string
    if cfg.auth_header:
        headers["Authorization"] = cfg.auth_header

    body = json.dumps({"queries": queries}, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(cfg.endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Neon HTTP {exc.code}: {detail}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Idempotent zero-PII seed script for ActGuard (D1)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Verify constraints locally and print deterministic SQL summary without network calls")
    mode.add_argument("--apply", action="store_true", help="Apply seed transaction to Neon via HTTPS /sql")
    args = parser.parse_args(argv)

    validate_seed_dataset()
    queries = build_queries()

    if args.dry_run:
        digest = hashlib.sha256(
            json.dumps(queries, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        summary = {
            "target": "neon-actguard",
            "mode": "dry-run",
            "tenant_id": TENANT_ID,
            "actions": len(ACTIONS),
            "states": {
                s: sum(1 for a in ACTIONS if a["state"] == s)
                for s in ("COMPLETED", "PENDING_APPROVAL", "NEEDS_RECONCILIATION", "REJECTED")
            },
            "action_transitions": sum(len(a["transitions"]) for a in ACTIONS),
            "outbox_events": sum(1 for a in ACTIONS if a["outbox"] is not None),
            "otel_spans": len(OTEL_SPANS),
            "chaos_runs": 1,
            "sql_statements": len(queries),
            "plan_sha256": digest,
            "constraints_verified": [
                "actions.state CHECK",
                "actions.risk_tier CHECK",
                "chk_four_eyes_rbac",
                "chk_approved_has_approver",
                "outbox_events WHERE NOT EXISTS guard",
                "otel_spans ON CONFLICT (trace_id, span_id) DO NOTHING",
                "chaos_runs ON CONFLICT (id) DO NOTHING",
            ],
        }
        print(json.dumps(summary, indent=2))
        print("-- Deterministic SQL Statements (parameterized) --")
        for idx, q in enumerate(queries, start=1):
            print(f"[{idx:02d}] {q['query']} -- params={json.dumps(q['params'], separators=(',', ':'))}")
        return 0

    cfg = resolve_neon_config()
    result = post_neon_transaction(cfg, queries)
    results = result.get("results") or []
    print(json.dumps({
        "target": "neon-actguard",
        "mode": "apply",
        "endpoint": cfg.endpoint,
        "statements_executed": len(results),
        "status": "ok",
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
