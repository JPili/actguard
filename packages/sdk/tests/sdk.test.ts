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
    expect(rolled).toBeTruthy();
  });
});
