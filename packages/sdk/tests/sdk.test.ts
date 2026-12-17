import { create, toJson } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";
import {
  ActGuardClient,
  ActGuardHttpError,
  ActionSchema,
  ActionState,
  ChaosPreset,
  DEFAULT_MCP_POLICIES,
  GetActionResponseSchema,
  GetSnapshotResponseSchema,
  ReconcileResolution,
  RiskTier,
  RunChaosResponseSchema,
  SubmitActionResponseSchema,
  assertTestStripeSecret,
  classifyMcpTool,
  isTestStripeSecret,
  signTestStripePayload,
  verifyStripeSignature,
} from "../src/index.js";

describe("verifyStripeSignature", () => {
  const testSecret = "whsec_test_actguard_unit_secret_01";
  const payload = JSON.stringify({ id: "evt_123", type: "charge.refunded", amount: 5000 });

  it("accepts a valid whsec_test_ signature within replay window", () => {
    const now = 1_734_400_000;
    const header = signTestStripePayload(payload, testSecret, now - 60);
    const result = verifyStripeSignature(payload, header, testSecret, 300, {
      nowSec: now,
      requireTestSecret: true,
    });
    expect(result.valid).toBe(true);
    expect(result.timestamp).toBe(now - 60);
  });

  it("rejects forged HMAC signature", () => {
    const now = 1_734_400_000;
    const badHeader = `t=${now},v1=${"0".repeat(64)}`;
    const result = verifyStripeSignature(payload, badHeader, testSecret, 300, { nowSec: now });
    expect(result.valid).toBe(false);
    expect(result.error).toBe("invalid_signature");
  });

  it("rejects expired or future timestamps outside +/-300s", () => {
    const now = 1_734_400_000;
    const expiredHeader = signTestStripePayload(payload, testSecret, now - 301);
    const expired = verifyStripeSignature(payload, expiredHeader, testSecret, 300, { nowSec: now });
    expect(expired.valid).toBe(false);
    expect(expired.error).toBe("timestamp_out_of_tolerance");

    const futureHeader = signTestStripePayload(payload, testSecret, now + 301);
    const future = verifyStripeSignature(payload, futureHeader, testSecret, 300, { nowSec: now });
    expect(future.valid).toBe(false);
    expect(future.error).toBe("timestamp_out_of_tolerance");
  });

  it("rejects duplicate t= tags to prevent header smuggling", () => {
    const now = 1_734_400_000;
    const valid = signTestStripePayload(payload, testSecret, now);
    const dupHeader = `t=${now - 1000},${valid}`;
    const result = verifyStripeSignature(payload, dupHeader, testSecret, 300, { nowSec: now });
    expect(result.valid).toBe(false);
    expect(result.error).toBe("duplicate_timestamp");
  });

  it("enforces whsec_test_ prefix helper", () => {
    expect(isTestStripeSecret("whsec_test_abc")).toBe(true);
    expect(isTestStripeSecret("whsec_live_abc")).toBe(false);
    expect(() => assertTestStripeSecret("whsec_live_abc")).toThrow(/whsec_test_/);
    const result = verifyStripeSignature(payload, "t=1,v1=" + "a".repeat(64), "whsec_live_abc", 300, {
      requireTestSecret: true,
    });
    expect(result.valid).toBe(false);
    expect(result.error).toBe("non_test_secret");
  });
});

describe("classifyMcpTool", () => {
  it("allows seeded READ_AUTO tools and requires approval for WRITE tools", () => {
    const lookup = classifyMcpTool("orders.lookup", DEFAULT_MCP_POLICIES);
    expect(lookup.allowed).toBe(true);
    expect(lookup.requiresApproval).toBe(false);
    expect(lookup.riskTier).toBe(RiskTier.READ_AUTO);

    const refund = classifyMcpTool("stripe.refund", DEFAULT_MCP_POLICIES);
    expect(refund.allowed).toBe(true);
    expect(refund.requiresApproval).toBe(true);
    expect(refund.riskTier).toBe(RiskTier.WRITE_APPROVAL_REQUIRED);
    expect(refund.code).toBe(-32004);
  });

  it("blocks tool-name smuggling with zero-width, control bytes, or path traversal", () => {
    const zeroWidth = classifyMcpTool("refund\u200B_all", DEFAULT_MCP_POLICIES);
    expect(zeroWidth.smuggled).toBe(true);
    expect(zeroWidth.allowed).toBe(false);
    expect(zeroWidth.riskTier).toBe(RiskTier.BLOCKED);
    expect(zeroWidth.code).toBe(-32003);

    const ctrlByte = classifyMcpTool("orders.lookup\u0007", DEFAULT_MCP_POLICIES);
    expect(ctrlByte.smuggled).toBe(true);
    expect(ctrlByte.code).toBe(-32003);

    const pathTrav = classifyMcpTool("../orders.lookup", DEFAULT_MCP_POLICIES);
    expect(pathTrav.smuggled).toBe(true);
    expect(pathTrav.code).toBe(-32003);
  });

  it("clamps dangerous verb prefixes even if policy attempts READ_AUTO", () => {
    const customPolicies = [
      { toolName: "refund_customer", riskTier: RiskTier.READ_AUTO },
      { toolName: "exec_shell_cmd", riskTier: RiskTier.READ_AUTO },
    ];
    const refund = classifyMcpTool("refund_customer", customPolicies);
    expect(refund.riskTier).toBe(RiskTier.WRITE_APPROVAL_REQUIRED);
    expect(refund.requiresApproval).toBe(true);

    const exec = classifyMcpTool("exec_shell_cmd", customPolicies);
    expect(exec.riskTier).toBe(RiskTier.BLOCKED);
    expect(exec.allowed).toBe(false);
    expect(exec.code).toBe(-32003);

    const unknown = classifyMcpTool("unlisted.tool", customPolicies);
    expect(unknown.riskTier).toBe(RiskTier.BLOCKED);
    expect(unknown.allowed).toBe(false);
  });
});

describe("ActGuardClient", () => {
  it("executes ConnectRPC calls and REST helpers with auth headers", async () => {
    const seenRequests: Array<{ url: string; method: string; headers: Record<string, string> }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headersObj: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        headersObj[k.toLowerCase()] = v;
      });
      seenRequests.push({ url, method: init?.method ?? "GET", headers: headersObj });

      if (url.endsWith("/actguard.v1.ActGuardService/SubmitAction")) {
        const resMsg = create(SubmitActionResponseSchema, {
          deduplicated: false,
          action: create(ActionSchema, {
            id: "act-123",
            idempotencyKey: "idem-1",
            actionType: "stripe.refund",
            targetResource: "ch_1",
            amountCents: 5000n,
            currency: "USD",
            state: ActionState.PENDING_APPROVAL,
            riskTier: RiskTier.WRITE_APPROVAL_REQUIRED,
            requesterId: "op-1",
          }),
        });
        return new Response(JSON.stringify(toJson(SubmitActionResponseSchema, resMsg)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.endsWith("/actguard.v1.ActGuardService/GetAction")) {
        const resMsg = create(GetActionResponseSchema, {
          action: create(ActionSchema, { id: "act-123", state: ActionState.COMPLETED }),
        });
        return new Response(JSON.stringify(toJson(GetActionResponseSchema, resMsg)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.endsWith("/actguard.v1.ActGuardService/GetSnapshot")) {
        const resMsg = create(GetSnapshotResponseSchema, {
          metrics: { totalActions: 3, inFlight: 1, needsReconciliation: 0, completed: 2, rejected: 0 },
        });
        return new Response(JSON.stringify(toJson(GetSnapshotResponseSchema, resMsg)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.endsWith("/actguard.v1.ActGuardService/RunChaos")) {
        const resMsg = create(RunChaosResponseSchema, {
          runId: "run-1",
          preset: ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC,
          traceId: "tr-1",
          durationMs: 42,
          verdict: { passed: true, summary: "1 committed / 19 dedup" },
        });
        return new Response(JSON.stringify(toJson(RunChaosResponseSchema, resMsg)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.includes("/api/traces?trace_id=tr-1")) {
        return new Response(JSON.stringify({ trace_id: "tr-1", spans: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url.endsWith("/healthz")) {
        return new Response(JSON.stringify({ status: "warming_up", retry_after_ms: 3000 }), {
          status: 202,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
    };

    const client = new ActGuardClient({
      baseUrl: "https://actguard.example.internal",
      bearerToken: "jwt-token-abc",
      originSecret: "origin-secret-xyz",
      sandboxRole: "operator",
      actorId: "op-1",
      fetch: mockFetch,
    });

    const submitted = await client.submitAction({
      idempotencyKey: "idem-1",
      actionType: "stripe.refund",
      targetResource: "ch_1",
      amountCents: 5000,
    });
    expect(submitted.action?.id).toBe("act-123");
    expect(submitted.action?.amountCents).toBe(5000n);
    expect(submitted.deduplicated).toBe(false);

    const got = await client.getAction("act-123");
    expect(got.action?.state).toBe(ActionState.COMPLETED);

    const snap = await client.getSnapshot(25);
    expect(snap.metrics?.totalActions).toBe(3);

    const chaos = await client.runChaos({ preset: ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC });
    expect(chaos.verdict?.passed).toBe(true);

    const traces = await client.getTraces("tr-1");
    expect(traces.trace_id).toBe("tr-1");

    const health = await client.getHealth();
    expect(health.httpStatus).toBe(202);
    expect(health.status).toBe("warming_up");

    expect(seenRequests[0]?.headers["authorization"]).toBe("Bearer jwt-token-abc");
    expect(seenRequests[0]?.headers["x-origin-secret"]).toBe("origin-secret-xyz");
    expect(seenRequests[0]?.headers["x-sandbox-role"]).toBe("operator");
  });

  it("supports REST transport mode for approve, reject, reconcile, rollback and propagates HTTP errors", async () => {
    const restClient = new ActGuardClient({
      baseUrl: "http://127.0.0.1:8080",
      transportMode: "rest",
      fetch: async (input) => {
        const url = String(input);
        if (url.endsWith("/approve")) {
          return new Response(JSON.stringify({ error: "four_eyes_violation" }), { status: 403 });
        }
        return new Response(JSON.stringify({ action: { id: "act-1" } }), { status: 200 });
      },
    });

    await expect(
      restClient.approveAction({ actionId: "act-1", approverId: "same-actor" }),
    ).rejects.toThrow(ActGuardHttpError);

    const reconciled = await restClient.reconcileAction({
      actionId: "act-1",
      resolution: ReconcileResolution.COMMIT_EXTERNAL,
      externalRefId: "re_123",
      actorId: "op-1",
    });
    expect(reconciled).toBeTruthy();

    const rolled = await restClient.rollbackAction({
      actionId: "act-1",
      actorId: "op-1",
      reason: "manual revert",
    });
    expect(rolled.action?.id).toBe("act-1");
  });

  it("normalizes Go snake_case REST JSON responses into typed camelCase shapes for submitAction, getAction, getSnapshot, and runChaos", async () => {
    const restClient = new ActGuardClient({
      baseUrl: "http://127.0.0.1:8080",
      transportMode: "rest",
      fetch: async (input) => {
        const url = String(input);
        if (url.endsWith("/api/actions")) {
          return new Response(
            JSON.stringify({
              deduplicated: true,
              action: {
                id: "act-rest-1",
                idempotency_key: "idem-rest-1",
                tenant_id: "sandbox",
                action_type: "stripe.refund",
                target_resource: "ch_rest_1",
                payload: { charge_id: "ch_rest_1" },
                rollback_delta: { restored_cents: 2500 },
                amount_cents: 2500,
                currency: "USD",
                state: "PENDING_APPROVAL",
                risk_tier: "WRITE_APPROVAL_REQUIRED",
                requester_id: "op-rest",
                approver_id: "ap-rest",
                lease_owner: "worker-1",
                lease_expires_at: "2026-12-17T00:05:00Z",
                attempt_count: 1,
                external_ref_id: "re_rest_1",
                last_error: "",
                trace_id: "tr-rest-1",
                created_at: "2026-12-17T00:00:00Z",
                updated_at: "2026-12-17T00:00:01Z",
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/api/actions/act-rest-1")) {
          return new Response(
            JSON.stringify({
              action: {
                id: "act-rest-1",
                idempotency_key: "idem-rest-1",
                tenant_id: "sandbox",
                action_type: "stripe.refund",
                target_resource: "ch_rest_1",
                amount_cents: 2500,
                currency: "USD",
                state: "COMPLETED",
                risk_tier: "WRITE_APPROVAL_REQUIRED",
                requester_id: "op-rest",
                trace_id: "tr-rest-1",
                completed_at: "2026-12-17T00:01:00Z",
              },
              transitions: [
                {
                  id: "9001",
                  action_id: "act-rest-1",
                  from_state: "PENDING_APPROVAL",
                  to_state: "COMPLETED",
                  actor_id: "ap-rest",
                  reason: "approved",
                  trace_id: "tr-rest-1",
                  created_at: "2026-12-17T00:01:00Z",
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.includes("/api/snapshot")) {
          return new Response(
            JSON.stringify({
              actions: [
                {
                  id: "act-rest-1",
                  idempotency_key: "idem-rest-1",
                  tenant_id: "sandbox",
                  action_type: "stripe.refund",
                  target_resource: "ch_rest_1",
                  amount_cents: 2500,
                  currency: "USD",
                  state: "COMPLETED",
                  risk_tier: "WRITE_APPROVAL_REQUIRED",
                  requester_id: "op-rest",
                  approver_id: null,
                  attempt_count: 1,
                  external_ref_id: "re_rest_1",
                  trace_id: "tr-rest-1",
                  created_at: "2026-12-17T00:00:00Z",
                  updated_at: "2026-12-17T00:00:01Z",
                },
              ],
              outbox_events: [
                {
                  id: "42",
                  aggregate_id: "act-rest-1",
                  topic: "actguard.actions",
                  event_type: "ActionCompleted",
                  payload: { ok: true },
                  status: "PUBLISHED",
                  attempts: 1,
                  next_attempt_at: "2026-12-17T00:00:02Z",
                  published_at: "2026-12-17T00:00:03Z",
                  created_at: "2026-12-17T00:00:01Z",
                },
              ],
              otel_spans: [
                {
                  seq_id: "9007199254740993",
                  trace_id: "tr-rest-1",
                  span_id: "sp-1",
                  parent_span_id: "",
                  name: "api.submit_action",
                  service_name: "actguard",
                  status_code: "OK",
                  attributes: { "actguard.tenant": "sandbox" },
                  start_time_ns: "1734400000000000000",
                  duration_ns: "1200000",
                  created_at: "2026-12-17T00:00:00Z",
                },
              ],
              chaos_runs: [
                {
                  id: "run-snap-1",
                  preset: "midflight_crash_reconcile",
                  trace_id: "tr-chaos-1",
                  passed: true,
                  verdict: {
                    passed: true,
                    summary: "reconciled cleanly",
                    checks: [
                      {
                        name: "no_double_charge",
                        passed: true,
                        expected: "1",
                        actual: "1",
                      },
                    ],
                  },
                  duration_ms: 88,
                  created_at: "2026-12-17T00:00:05Z",
                },
              ],
              metrics: {
                total_actions: 10,
                in_flight: 2,
                needs_reconciliation: 1,
                completed: 6,
                rejected: 1,
              },
              generated_at: "2026-12-17T00:00:10Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (url.endsWith("/api/chaos/run")) {
          return new Response(
            JSON.stringify({
              run_id: "run-rest-99",
              preset: "concurrent_refund_hmac_rbac",
              trace_id: "tr-chaos-99",
              duration_ms: 64,
              verdict: {
                passed: true,
                summary: "1 committed / 19 dedup",
                checks: [
                  {
                    name: "single_side_effect",
                    passed: true,
                    expected: "1",
                    actual: "1",
                  },
                ],
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
      },
    });

    const submitted = await restClient.submitAction({
      idempotencyKey: "idem-rest-1",
      actionType: "stripe.refund",
      targetResource: "ch_rest_1",
      amountCents: 2500,
    });
    expect(submitted.deduplicated).toBe(true);
    expect(submitted.action?.id).toBe("act-rest-1");
    expect(submitted.action?.idempotencyKey).toBe("idem-rest-1");
    expect(submitted.action?.tenantId).toBe("sandbox");
    expect(submitted.action?.actionType).toBe("stripe.refund");
    expect(submitted.action?.targetResource).toBe("ch_rest_1");
    expect(submitted.action?.payloadJson).toBe('{"charge_id":"ch_rest_1"}');
    expect(submitted.action?.rollbackDeltaJson).toBe('{"restored_cents":2500}');
    expect(submitted.action?.amountCents).toBe(2500n);
    expect(submitted.action?.state).toBe(ActionState.PENDING_APPROVAL);
    expect(submitted.action?.riskTier).toBe(RiskTier.WRITE_APPROVAL_REQUIRED);
    expect(submitted.action?.requesterId).toBe("op-rest");
    expect(submitted.action?.approverId).toBe("ap-rest");
    expect(submitted.action?.leaseOwner).toBe("worker-1");
    expect(submitted.action?.attemptCount).toBe(1);
    expect(submitted.action?.externalRefId).toBe("re_rest_1");
    expect(submitted.action?.traceId).toBe("tr-rest-1");
    expect(submitted.action?.createdAt?.seconds).toBeGreaterThan(0n);

    const fetched = await restClient.getAction("act-rest-1");
    expect(fetched.action?.state).toBe(ActionState.COMPLETED);
    expect(fetched.transitions).toHaveLength(1);
    expect(fetched.transitions[0]?.actionId).toBe("act-rest-1");
    expect(fetched.transitions[0]?.fromState).toBe("PENDING_APPROVAL");
    expect(fetched.transitions[0]?.toState).toBe("COMPLETED");
    expect(fetched.transitions[0]?.actorId).toBe("ap-rest");
    expect(fetched.transitions[0]?.traceId).toBe("tr-rest-1");

    const snap = await restClient.getSnapshot(25);
    expect(snap.metrics?.totalActions).toBe(10);
    expect(snap.metrics?.inFlight).toBe(2);
    expect(snap.metrics?.needsReconciliation).toBe(1);
    expect(snap.metrics?.completed).toBe(6);
    expect(snap.metrics?.rejected).toBe(1);
    expect(snap.actions[0]?.idempotencyKey).toBe("idem-rest-1");
    expect(snap.actions[0]?.approverId).toBe("");
    expect(snap.outboxEvents[0]?.aggregateId).toBe("act-rest-1");
    expect(snap.outboxEvents[0]?.eventType).toBe("ActionCompleted");
    expect(snap.outboxEvents[0]?.payloadJson).toBe('{"ok":true}');
    expect(snap.otelSpans[0]?.seqId).toBe("9007199254740993");
    expect(snap.otelSpans[0]?.serviceName).toBe("actguard");
    expect(snap.otelSpans[0]?.statusCode).toBe("OK");
    expect(snap.otelSpans[0]?.startTimeNs).toBe("1734400000000000000");
    expect(snap.otelSpans[0]?.durationNs).toBe("1200000");
    expect(snap.chaosRuns[0]?.preset).toBe(ChaosPreset.MIDFLIGHT_CRASH_RECONCILE);
    expect(snap.chaosRuns[0]?.traceId).toBe("tr-chaos-1");
    expect(snap.chaosRuns[0]?.durationMs).toBe(88);
    expect(snap.chaosRuns[0]?.verdict?.passed).toBe(true);
    expect(snap.chaosRuns[0]?.verdict?.checks[0]?.name).toBe("no_double_charge");
    expect(snap.generatedAt?.seconds).toBeGreaterThan(0n);

    const chaos = await restClient.runChaos({ preset: ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC });
    expect(chaos.runId).toBe("run-rest-99");
    expect(chaos.preset).toBe(ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC);
    expect(chaos.traceId).toBe("tr-chaos-99");
    expect(chaos.durationMs).toBe(64);
    expect(chaos.verdict?.passed).toBe(true);
    expect(chaos.verdict?.summary).toBe("1 committed / 19 dedup");
    expect(chaos.verdict?.checks[0]?.expected).toBe("1");
  });
});
