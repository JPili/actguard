import {
  SELF,
  createExecutionContext,
  env,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import {
  KAFKA_API_VERSIONS_V0_FRAME,
  probeKafkaSocket,
  type CloudflareConnectFn,
} from "../src/kafka-heartbeat.js";
import worker, {
  resetL1CacheForTests,
  runAivenKafkaHeartbeat,
  runKafkaHeartbeat,
  type EdgeEnv,
} from "../src/index.js";
import type { GlobalGateDO } from "../src/global-gate-do.js";

const ORIGIN_CONTROL = "http://127.0.0.1:19841/__control";

async function resetHarness() {
  await fetch(`${ORIGIN_CONTROL}/reset`);
}

async function setOriginMode(mode: "awake" | "sleeping" | "slow") {
  await fetch(`${ORIGIN_CONTROL}/mode?mode=${mode}`);
}

async function setAivenState(state: "RUNNING" | "POWEROFF") {
  await fetch(`${ORIGIN_CONTROL}/aiven?state=${state}`);
}

async function getStats(): Promise<{
  neonHits: number;
  originHits: number;
  originMode: string;
  lastOriginSecret: string;
  lastStripeSignature: string;
  aivenState: string;
  aivenPutPowered: number;
}> {
  const res = await fetch(`${ORIGIN_CONTROL}/stats`);
  return (await res.json()) as {
    neonHits: number;
    originHits: number;
    originMode: string;
    lastOriginSecret: string;
    lastStripeSignature: string;
    aivenState: string;
    aivenPutPowered: number;
  };
}

async function signHmacHeader(secret: string, body: string, tsSec: number): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`${tsSec}.${body}`)),
  );
  let hex = "";
  for (const b of sig) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `t=${tsSec},v1=${hex}`;
}

beforeEach(async () => {
  await resetHarness();
  resetL1CacheForTests();
  const typedEnv = env as unknown as EdgeEnv;
  const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
  await stub.fetch("https://gate/reset", { method: "POST" });
  if (typedEnv.FALLBACK_KV) {
    await typedEnv.FALLBACK_KV.delete("FORCE_EDGE_FALLBACK");
  }
});

describe("ActGuard Cloudflare Edge Gateway & GlobalGateDO", () => {
  it("GET /api/snapshot queries Neon via HTTPS with L1 RAM + L2 GlobalGateDO SQLite SWR cache and 0 origin wakes", async () => {
    const first = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(first.status).toBe(200);
    expect(first.headers.get("X-Edge-Cache")).toBe("MISS");
    expect(first.headers.get("X-Demo-Runtime")).toBe("live-origin");
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    expect(first.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
    expect(first.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(first.headers.get("X-Frame-Options")).toBe("DENY");

    const statsAfterFirst = await getStats();
    expect(statsAfterFirst.neonHits).toBe(5);
    expect(statsAfterFirst.originHits).toBe(0);

    const snap = (await first.json()) as {
      otel_spans: Array<{ seq_id: string }>;
      metrics: { total_actions: number; completed: number };
    };
    expect(snap.metrics.total_actions).toBe(3);
    expect(snap.metrics.completed).toBe(2);
    expect(snap.otel_spans[0]?.seq_id).toBe("9007199254740993");

    // Second hit within 15s returns HIT with 0 extra Neon queries (even after L1 isolate eviction via L2 DO)
    resetL1CacheForTests();
    const second = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(second.status).toBe(200);
    expect(second.headers.get("X-Edge-Cache")).toBe("HIT");

    const statsAfterSecond = await getStats();
    expect(statsAfterSecond.neonHits).toBe(5);
    expect(statsAfterSecond.originHits).toBe(0);

    // Seed 20s-old L2 DO cached entry -> returns STALE immediately and triggers waitUntil refresh
    resetL1CacheForTests();
    const typedEnv = env as unknown as EdgeEnv;
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    await stub.fetch("https://gate/cache", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        key: "GET:/api/snapshot",
        cached_at_ms: Date.now() - 20_000,
        payload_json: JSON.stringify({ stale_seed: true }),
        etag: 'W/"stale"',
      }),
    });

    const staleResp = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(staleResp.status).toBe(200);
    expect(staleResp.headers.get("X-Edge-Cache")).toBe("STALE");
    expect(await staleResp.json()).toEqual({ stale_seed: true });

    // Allow background waitUntil refresh to settle and confirm Neon was queried
    await new Promise((r) => setTimeout(r, 80));
    const statsAfterStale = await getStats();
    expect(statsAfterStale.neonHits).toBe(10);
    const refreshed = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(refreshed.headers.get("X-Edge-Cache")).toBe("HIT");
  });

  it("GET /healthz executes 0 Neon queries, returns 200 when awake, and 202 warming_up with single-flight wake when sleeping", async () => {
    const healthy = await SELF.fetch("https://edge.actguard.test/healthz");
    expect(healthy.status).toBe(200);
    const healthyJson = (await healthy.json()) as { status: string };
    expect(healthyJson.status).toBe("ok");

    const statsAwake = await getStats();
    expect(statsAwake.neonHits).toBe(0);
    expect(statsAwake.lastOriginSecret).toBe("test_origin_secret");

    // Sleeping origin -> 503 triggers 202 warming_up + DO single-flight wake
    await setOriginMode("sleeping");
    const warming = await SELF.fetch("https://edge.actguard.test/healthz");
    expect(warming.status).toBe(202);
    expect(warming.headers.get("Cache-Control")).toBe("no-store");
    expect(await warming.json()).toEqual({
      status: "warming_up",
      retry_after_ms: 3000,
    });

    const statsSleep = await getStats();
    expect(statsSleep.neonHits).toBe(0);

    // Verify GlobalGateDO enforces single-flight cooldown on /wake
    const typedEnv = env as unknown as EdgeEnv;
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    const wakeAgain = await stub.fetch("https://gate/wake", { method: "POST" });
    expect(wakeAgain.status).toBe(202);
    const wakeJson = (await wakeAgain.json()) as { single_flight: boolean; started: boolean };
    expect(wakeJson.single_flight).toBe(true);
    expect(wakeJson.started).toBe(false);
  });

  it("expires stale GlobalGateDO active=1 wake latch after 60s TTL so fresh wakes are not blocked", async () => {
    await setOriginMode("sleeping");
    const typedEnv = env as unknown as EdgeEnv;
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));

    // Recent active=1 (<60s old, even past 15s cooldown) still guards single-flight
    await runInDurableObject(stub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
      state.storage.sql.exec(
        `INSERT INTO wake_state (id, last_wake_ms, active, last_status)
         VALUES (1, ?, 1, 202)
         ON CONFLICT(id) DO UPDATE SET last_wake_ms = excluded.last_wake_ms, active = 1, last_status = 202`,
        Date.now() - 30_000,
      );
    });
    const activeWakeResp = await stub.fetch("https://gate/wake", { method: "POST" });
    expect(activeWakeResp.status).toBe(202);
    const activeWakeJson = (await activeWakeResp.json()) as {
      single_flight: boolean;
      started: boolean;
    };
    expect(activeWakeJson.single_flight).toBe(true);
    expect(activeWakeJson.started).toBe(false);

    // Stale active=1 (>60s old, e.g. DO evicted mid-probe) expires and permits a fresh wake
    const staleWakeMs = Date.now() - 61_000;
    await runInDurableObject(stub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
      state.storage.sql.exec(
        `INSERT INTO wake_state (id, last_wake_ms, active, last_status)
         VALUES (1, ?, 1, 202)
         ON CONFLICT(id) DO UPDATE SET last_wake_ms = excluded.last_wake_ms, active = 1, last_status = 202`,
        staleWakeMs,
      );
    });
    const staleWakeResp = await stub.fetch("https://gate/wake", { method: "POST" });
    expect(staleWakeResp.status).toBe(202);
    const staleWakeJson = (await staleWakeResp.json()) as {
      status: string;
      single_flight: boolean;
      started: boolean;
    };
    expect(staleWakeJson.status).toBe("warming_up");
    expect(staleWakeJson.single_flight).toBe(true);
    expect(staleWakeJson.started).toBe(true);

    const statusResp = await stub.fetch("https://gate/status", { method: "GET" });
    expect(statusResp.status).toBe(200);
    const statusJson = (await statusResp.json()) as {
      wake_state: { last_wake_ms: number; active: number } | null;
    };
    expect(statusJson.wake_state).not.toBeNull();
    expect(statusJson.wake_state!.last_wake_ms).toBeGreaterThan(staleWakeMs);
  });

  it("enforces Sec-Fetch-Site, Content-Type, streaming 16KB body cap, chaos preset allowlist, and RL_IP 429", async () => {
    // 1. Missing Sec-Fetch-Site -> 403
    const noFetchSite = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
    });
    expect(noFetchSite.status).toBe(403);

    // 2. Wrong Content-Type -> 415
    const wrongCt = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
    });
    expect(wrongCt.status).toBe(415);

    // application/connect+json rejected on /api/*, allowed on /actguard.v1.ActGuardService/*
    const connectOnRest = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/connect+json",
      },
      body: "{}",
    });
    expect(connectOnRest.status).toBe(415);

    const connectOnRpc = await SELF.fetch(
      "https://edge.actguard.test/actguard.v1.ActGuardService/GetSnapshot",
      {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/connect+json",
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: "{}",
      },
    );
    expect(connectOnRpc.status).toBe(200);

    // 3. Streaming 16,384 B cap with spoofed Content-Length -> 16384 B passes, 16385 B chunked -> 413
    const exactPrefix = '{"preset":"concurrent_refund_hmac_rbac","padding":"';
    const exactSuffix = '"}';
    const exact16384 =
      exactPrefix + "a".repeat(16_384 - exactPrefix.length - exactSuffix.length) + exactSuffix;
    expect(exact16384.length).toBe(16_384);
    const atCap = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.111",
      },
      body: exact16384,
    });
    expect(atCap.status).toBe(200);

    const over16385 =
      exactPrefix + "a".repeat(16_385 - exactPrefix.length - exactSuffix.length) + exactSuffix;
    expect(over16385.length).toBe(16_385);
    const encodedOver = new TextEncoder().encode(over16385);
    const streamBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encodedOver.subarray(0, 8192));
        controller.enqueue(encodedOver.subarray(8192));
        controller.close();
      },
    });
    const tooLarge = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "Content-Length": "100",
        "CF-Connecting-IP": "198.51.100.11",
      },
      body: streamBody,
    });
    expect(tooLarge.status).toBe(413);

    // 4. Disallowed chaos preset -> 400
    const badPreset = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.12",
      },
      body: JSON.stringify({ preset: "rm_rf_everything" }),
    });
    expect(badPreset.status).toBe(400);

    // 5. Per-PoP RL_IP 6/60s/IP -> 7th request from same IP returns 429
    for (let i = 0; i < 6; i++) {
      const ok = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.99",
        },
        body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
      });
      expect(ok.status).toBe(200);
    }
    const rlBlocked = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.99",
      },
      body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
    });
    expect(rlBlocked.status).toBe(429);
    expect(rlBlocked.headers.get("Retry-After")).toBe("60");
  });

  it("enforces GlobalGateDO 30/60s global rate limit across distinct IPs", async () => {
    for (let i = 0; i < 30; i++) {
      const resp = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "CF-Connecting-IP": `203.0.113.${i + 1}`,
        },
        body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
      });
      expect(resp.status).toBe(200);
    }

    const thirtyFirst = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.200",
      },
      body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
    });
    expect(thirtyFirst.status).toBe(429);
    expect(Number(thirtyFirst.headers.get("Retry-After"))).toBeGreaterThan(0);
  });

  it("verifies Stripe HMAC at edge (401 on invalid/expired), enforces 64KB cap, proxies reads, and runs 12h Cron without waking origin", async () => {
    const stripeBody = JSON.stringify({ id: "evt_1" });
    const nowSec = Math.floor(Date.now() / 1000);
    const validSig = await signHmacHeader("whsec_test_actguard_edge_001", stripeBody, nowSec);

    // Unsigned / invalid / expired Stripe signatures return 401 BEFORE origin fetch
    const missingSig = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: stripeBody,
    });
    expect(missingSig.status).toBe(401);

    const badSig = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": `t=${nowSec},v1=${"a".repeat(64)}`,
      },
      body: stripeBody,
    });
    expect(badSig.status).toBe(401);

    const expiredSig = await signHmacHeader(
      "whsec_test_actguard_edge_001",
      stripeBody,
      nowSec - 600,
    );
    const expiredResp = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": expiredSig,
      },
      body: stripeBody,
    });
    expect(expiredResp.status).toBe(401);

    const statsBeforeValid = await getStats();
    expect(statsBeforeValid.originHits).toBe(0);

    const stripeOk = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": validSig,
      },
      body: stripeBody,
    });
    expect(stripeOk.status).toBe(200);

    const statsAfterStripe = await getStats();
    expect(statsAfterStripe.lastStripeSignature).toContain(`t=${nowSec}`);

    // >64KB webhook rejected with 413
    const hugeWebhook = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "x".repeat(65_537),
    });
    expect(hugeWebhook.status).toBe(413);

    // Read proxies (/api/actions, /api/traces) -> 200 awake, 202 sleeping
    const tracesOk = await SELF.fetch("https://edge.actguard.test/api/traces?trace_id=tr-1");
    expect(tracesOk.status).toBe(200);

    await setOriginMode("sleeping");
    const actionsSleeping = await SELF.fetch("https://edge.actguard.test/api/actions/act-1");
    expect(actionsSleeping.status).toBe(202);

    // Wait deterministically for the background GlobalGateDO single-flight wake triggered by actionsSleeping to complete
    const typedEnv = env as unknown as EdgeEnv;
    const gateStub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    for (let i = 0; i < 20; i++) {
      const stResp = await gateStub.fetch("https://gate/status", { method: "GET" });
      const stJson = (await stResp.json()) as { wake_state: { active: number } | null };
      if (!stJson.wake_state || stJson.wake_state.active === 0) {
        break;
      }
      await new Promise((r) => setTimeout(r, 40));
    }

    // 12h scheduled() refreshes Neon cache only, 0 origin wakes
    const statsBeforeCron = await getStats();
    const ctx = createExecutionContext();
    await worker.scheduled(
      { cron: "0 */12 * * *", scheduledTime: Date.now(), noRetry: () => {} },
      env as unknown as EdgeEnv,
      ctx,
    );
    await waitOnExecutionContext(ctx);
    const statsAfterCron = await getStats();
    expect(statsAfterCron.neonHits).toBe(statsBeforeCron.neonHits + 5);
    expect(statsAfterCron.originHits).toBe(statsBeforeCron.originHits);
  });

  it("serves static HTML assets with strict security headers and inline hydration CSP", async () => {
    const htmlResp = await SELF.fetch("https://edge.actguard.test/");
    expect(htmlResp.status).toBe(200);
    expect(htmlResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(htmlResp.headers.get("X-Frame-Options")).toBe("DENY");
    expect(htmlResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(htmlResp.headers.get("Content-Security-Policy")).toContain("'unsafe-inline'");
    expect(htmlResp.headers.get("Content-Security-Policy")).toContain("img-src 'self' data:");
    expect(htmlResp.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
  });

  it("enforces <=2500ms upstream timeout -> 202 warming_up, strips upstream fingerprint/cookie headers, and validates Origin & webhook Content-Type", async () => {
    // 1. Upstream Server / X-Powered-By / Set-Cookie headers are stripped
    const cleanResp = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        Origin: "https://edge.actguard.test",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.201",
      },
      body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
    });
    expect(cleanResp.status).toBe(200);
    expect(cleanResp.headers.get("Server")).toBeNull();
    expect(cleanResp.headers.get("X-Powered-By")).toBeNull();
    expect(cleanResp.headers.get("Set-Cookie")).toBeNull();

    // 2. Cross-origin Origin header rejected even if Sec-Fetch-Site is spoofed
    const crossOrigin = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        Origin: "https://evil.example",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.202",
      },
      body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
    });
    expect(crossOrigin.status).toBe(403);

    // 3. Non-JSON Content-Type on /api/webhooks/stripe -> 415
    const badWebhookCt = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "{}",
    });
    expect(badWebhookCt.status).toBe(415);

    // 4. Slow upstream (>2500ms) aborts within <=2500ms and returns 202 warming_up
    await setOriginMode("slow");
    const started = Date.now();
    const slowResp = await SELF.fetch("https://edge.actguard.test/api/traces?trace_id=tr-slow");
    const elapsed = Date.now() - started;
    expect(slowResp.status).toBe(202);
    expect(await slowResp.json()).toEqual({ status: "warming_up", retry_after_ms: 3000 });
    expect(elapsed).toBeLessThan(3_000);

    // Wait cleanly for background GlobalGateDO wake probe triggered by slowResp to settle
    const gateStub = (env as unknown as EdgeEnv).GLOBAL_GATE.get(
      (env as unknown as EdgeEnv).GLOBAL_GATE.idFromName("global"),
    );
    for (let i = 0; i < 20; i++) {
      const stResp = await gateStub.fetch("https://gate/status", { method: "GET" });
      const stJson = (await stResp.json()) as { wake_state: { active: number } | null };
      if (!stJson.wake_state || stJson.wake_state.active === 0) {
        break;
      }
      await new Promise((r) => setTimeout(r, 40));
    }

    // 5. Production loopback / raw IP literal guard prevents Cloudflare error 1003 pre-fetch
    const prodLikeEnv: EdgeEnv = {
      ...(env as unknown as EdgeEnv),
      ALLOW_LOOPBACK_ORIGIN: undefined,
    };
    for (const badOrigin of [
      "http://127.0.0.1:8080",
      "http://localhost:8080",
      "http://[::1]:8080",
      "http://0.0.0.0:8080",
      "http://203.0.113.5:8080",
      "",
    ]) {
      const ctx = createExecutionContext();
      const resp = await worker.fetch(
        new Request("https://edge.actguard.test/healthz"),
        { ...prodLikeEnv, ORIGIN_URL: badOrigin },
        ctx,
      );
      await waitOnExecutionContext(ctx);
      expect(resp.status).toBe(202);
    }
  });

  it("owns the sole 12h Aiven Kafka heartbeat cron: self-heals POWEROFF via PUT powered=true and probes dynamic broker ports with 0 Render wakes", async () => {
    // 1. POWEROFF -> self-heal via PUT {"powered":true}
    await setAivenState("POWEROFF");
    const statsBefore = await getStats();
    const aivenEnv: EdgeEnv = {
      ...(env as unknown as EdgeEnv),
      AIVEN_API_TOKEN: "test-aiven-token",
      AIVEN_PROJECT: "actguard-proj",
      AIVEN_SERVICE_NAME: "kafka-actguard",
      AIVEN_API_BASE_URL: "http://127.0.0.1:19841/__aiven/v1",
    };

    const ctx = createExecutionContext();
    await worker.scheduled(
      { cron: "0 */12 * * *", scheduledTime: Date.now(), noRetry: () => {} },
      aivenEnv,
      ctx,
    );
    await waitOnExecutionContext(ctx);

    const statsAfter = await getStats();
    expect(statsAfter.aivenPutPowered).toBe(1);
    expect(statsAfter.aivenState).toBe("RUNNING");
    expect(statsAfter.neonHits).toBe(statsBefore.neonHits + 5);
    expect(statsAfter.originHits).toBe(statsBefore.originHits);

    // 2. RUNNING -> cert/port-adaptive dynamic broker probe discovers port 21845 + certificate auth
    let probedEndpoint = "";
    let probedAuth = "";
    const runningResult = await runAivenKafkaHeartbeat(aivenEnv, {
      socketProbe: async (endpoint) => {
        probedEndpoint = `${endpoint.host}:${endpoint.port}`;
        probedAuth = endpoint.authMethod;
        return { reachable: true, reason: "mtls_port_live" };
      },
    });
    expect(runningResult.status).toBe("ok");
    expect(runningResult.brokerReachable).toBe(true);
    expect(probedEndpoint).toBe("kafka-test.aivencloud.com:21845");
    expect(probedAuth).toBe("certificate");
  });

  it("supports provider-agnostic 12h Kafka heartbeat via KAFKA_BOOTSTRAP_SERVERS with 0 Aiven API calls and 0 Render wakes", async () => {
    const statsBefore = await getStats();
    let fetchCalls = 0;
    let probedEndpoint = "";
    let probedUseTls = false;
    let probedAuth = "";

    // Even if legacy AIVEN_* vars (including stale AIVEN_KAFKA_REST_URL / AIVEN_KAFKA_TLS=false)
    // remain set during a cutover window, KAFKA_BOOTSTRAP_SERVERS wins cleanly and stays isolated.
    const genericEnv: EdgeEnv = {
      ...(env as unknown as EdgeEnv),
      KAFKA_BOOTSTRAP_SERVERS: "sasl_ssl://cluster-demo.eu.ntail.io:9092",
      KAFKA_TLS: "true",
      AIVEN_API_TOKEN: "stale-aiven-token",
      AIVEN_PROJECT: "stale-proj",
      AIVEN_SERVICE_NAME: "stale-svc",
      AIVEN_API_BASE_URL: "http://127.0.0.1:19841/__aiven/v1",
      AIVEN_KAFKA_REST_URL: "http://127.0.0.1:19841/__stale_aiven_rest",
      AIVEN_KAFKA_TLS: "false",
    };

    const okResult = await runKafkaHeartbeat(genericEnv, {
      fetchImpl: (async () => {
        fetchCalls++;
        return new Response("{}", { status: 200 });
      }) as unknown as typeof globalThis.fetch,
      socketProbe: async (endpoint) => {
        probedEndpoint = `${endpoint.host}:${endpoint.port}`;
        probedUseTls = endpoint.useTls;
        probedAuth = endpoint.authMethod;
        return { reachable: true, reason: "kafka_wire_probe_ok" };
      },
    });

    expect(okResult.status).toBe("ok");
    expect(okResult.brokerReachable).toBe(true);
    expect(okResult.endpoint).toBe("cluster-demo.eu.ntail.io:9092");
    expect(probedEndpoint).toBe("cluster-demo.eu.ntail.io:9092");
    expect(probedUseTls).toBe(true);
    expect(probedAuth).toBe("sasl");
    expect(fetchCalls).toBe(0);

    // Multi-broker failover within KAFKA_BOOTSTRAP_SERVERS
    const probedList: string[] = [];
    const failoverResult = await runKafkaHeartbeat(
      {
        KAFKA_BOOTSTRAP_SERVERS: "broker1.invalid:9092,broker2.eu.ntail.io",
        KAFKA_TLS: "true",
      },
      {
        socketProbe: async (endpoint) => {
          const uri = `${endpoint.host}:${endpoint.port}`;
          probedList.push(uri);
          return uri === "broker2.eu.ntail.io:9092"
            ? { reachable: true, reason: "kafka_wire_probe_ok" }
            : { reachable: false, reason: "socket_error" };
        },
      },
    );
    expect(failoverResult.status).toBe("ok");
    expect(failoverResult.endpoint).toBe("broker2.eu.ntail.io:9092");
    expect(probedList).toEqual(["broker1.invalid:9092", "broker2.eu.ntail.io:9092"]);

    // Unreachable generic broker reports degraded honestly without throwing
    const degradedResult = await runKafkaHeartbeat(
      {
        KAFKA_BOOTSTRAP_SERVERS: "unreachable.invalid:9092",
        KAFKA_TLS: "true",
      },
      {
        socketProbe: async () => ({ reachable: false, reason: "socket_timeout" }),
      },
    );
    expect(degradedResult.status).toBe("degraded");
    expect(degradedResult.brokerReachable).toBe(false);
    expect(degradedResult.reason).toBe("socket_timeout");

    // Unconfigured env skips cleanly
    const skipped = await runKafkaHeartbeat({});
    expect(skipped.status).toBe("skipped");
    expect(skipped.reason).toBe("unconfigured");

    const statsAfter = await getStats();
    expect(statsAfter.originHits).toBe(statsBefore.originHits);
    expect(statsAfter.aivenPutPowered).toBe(statsBefore.aivenPutPowered);
  });

  it("encodes exact 25-byte Kafka ApiVersions v0 frame and validates real wire probe outcomes", async () => {
    // 4-byte length prefix MUST equal remaining payload length (21 bytes, total 25 bytes)
    const view = new DataView(
      KAFKA_API_VERSIONS_V0_FRAME.buffer,
      KAFKA_API_VERSIONS_V0_FRAME.byteOffset,
      KAFKA_API_VERSIONS_V0_FRAME.byteLength,
    );
    expect(KAFKA_API_VERSIONS_V0_FRAME.byteLength).toBe(25);
    expect(view.getInt32(0, false)).toBe(21);
    expect(view.getInt16(4, false)).toBe(18); // ApiVersions
    expect(view.getInt16(6, false)).toBe(0); // v0
    expect(view.getInt32(8, false)).toBe(1); // correlation_id = 1

    const endpoint = {
      host: "cluster.eu.ntail.io",
      port: 9092,
      useTls: true,
      authMethod: "sasl" as const,
    };

    // 1. Valid chunked Kafka ApiVersionsResponse (corr_id = 1) -> reachable: true
    let writtenFrame: Uint8Array | undefined;
    const validConnect: CloudflareConnectFn = () => ({
      opened: Promise.resolve(),
      writable: new WritableStream<Uint8Array>({
        write(chunk) {
          writtenFrame = chunk;
        },
      }),
      readable: new ReadableStream<Uint8Array>({
        start(controller) {
          // Split 10-byte response across 2 chunks: [len=6 (4B)][corr_id=1 (4B)][err=0 (2B)]
          controller.enqueue(new Uint8Array([0x00, 0x00, 0x00, 0x06, 0x00]));
          controller.enqueue(new Uint8Array([0x00, 0x00, 0x01, 0x00, 0x00]));
          controller.close();
        },
      }),
      close: async () => {},
    });
    const okProbe = await probeKafkaSocket(validConnect, endpoint, 500);
    expect(okProbe).toEqual({ reachable: true, reason: "kafka_wire_probe_ok" });
    expect(writtenFrame?.byteLength).toBe(25);

    // 2. Stalled read MUST return socket_timeout (never false-positive ok)
    const stalledReadConnect: CloudflareConnectFn = () => ({
      opened: Promise.resolve(),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      readable: new ReadableStream<Uint8Array>({
        start() {
          // Intentionally never enqueues bytes
        },
      }),
      close: async () => {},
    });
    const timeoutProbe = await probeKafkaSocket(stalledReadConnect, endpoint, 250);
    expect(timeoutProbe).toEqual({ reachable: false, reason: "socket_timeout" });

    // 3. Immediate EOF (0 bytes) MUST return socket_eof
    const eofConnect: CloudflareConnectFn = () => ({
      opened: Promise.resolve(),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      readable: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.close();
        },
      }),
      close: async () => {},
    });
    expect(await probeKafkaSocket(eofConnect, endpoint, 500)).toEqual({
      reachable: false,
      reason: "socket_eof",
    });

    // 4. Non-Kafka bytes (e.g. HTTP/1.1 400) MUST return invalid_kafka_response
    const httpBytesConnect: CloudflareConnectFn = () => ({
      opened: Promise.resolve(),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      readable: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("HTTP/1.1 400 Bad Request\r\n"));
          controller.close();
        },
      }),
      close: async () => {},
    });
    expect(await probeKafkaSocket(httpBytesConnect, endpoint, 500)).toEqual({
      reachable: false,
      reason: "invalid_kafka_response",
    });
  });

  it("verifies POST /api/internal/billing-fallback HMAC, serves Tier-2 WASI/Temporal/Snapshot fallbacks, and enforces 11.5h/d Neon awake cap", async () => {
    const payload = JSON.stringify({ force_edge_fallback: true });
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Invalid HMAC -> 401
    const badHmac = await SELF.fetch("https://edge.actguard.test/api/internal/billing-fallback", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Fallback-Signature": `t=${nowSec},v1=${"0".repeat(64)}`,
      },
      body: payload,
    });
    expect(badHmac.status).toBe(401);

    // 2. Valid HMAC -> 200 & sets FALLBACK_KV FORCE_EDGE_FALLBACK=true
    const validSig = await signHmacHeader("fallback_hmac_test_secret_001", payload, nowSec);
    const okHmac = await SELF.fetch("https://edge.actguard.test/api/internal/billing-fallback", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Fallback-Signature": validSig,
      },
      body: payload,
    });
    expect(okHmac.status).toBe(200);
    expect(await okHmac.json()).toEqual({ ok: true, force_edge_fallback: true });

    // 3. Snapshot, WASI probe, and Temporal replay immediately serve Tier-2 200 with 0 Neon/origin hits
    const statsBefore = await getStats();
    const snapFb = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(snapFb.status).toBe(200);
    expect(snapFb.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(snapFb.headers.get("X-Fallback-Reason")).toBe("kv-force");

    const wasiResp = await SELF.fetch("https://edge.actguard.test/api/sandbox/wasi-probe", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "X-Sandbox-Role": "operator",
        "CF-Connecting-IP": "198.51.100.51",
      },
      body: JSON.stringify({ probe: "deny_host_fs", path: "/etc/passwd" }),
    });
    expect(wasiResp.status).toBe(200);
    expect(wasiResp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(await wasiResp.json()).toEqual({
      status: "blocked",
      escaped: false,
      exit_code: 77,
      fuel_used: 1200,
      runtime: "edge-sim",
    });

    const temporalResp = await SELF.fetch("https://edge.actguard.test/api/replay/temporal", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "X-Sandbox-Role": "operator",
        "CF-Connecting-IP": "198.51.100.51",
      },
      body: JSON.stringify({ inject_nondeterminism: true }),
    });
    expect(temporalResp.status).toBe(200);
    expect(temporalResp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    const temporalJson = (await temporalResp.json()) as {
      replayed: boolean;
      nondeterministic_error: boolean;
      sdk: string;
    };
    expect(temporalJson.replayed).toBe(false);
    expect(temporalJson.nondeterministic_error).toBe(true);
    expect(temporalJson.sdk).toBe("edge-sim");

    const statsAfter = await getStats();
    expect(statsAfter.neonHits).toBe(statsBefore.neonHits);
    expect(statsAfter.originHits).toBe(statsBefore.originHits);

    // 4. Disable KV force & verify 11.5h/d (41,400,000 ms) Neon awake cap trips Tier-2 BEFORE Neon
    const typedEnv = env as unknown as EdgeEnv;
    await typedEnv.FALLBACK_KV?.put("FORCE_EDGE_FALLBACK", "false");
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    const utcDate = new Date().toISOString().slice(0, 10);
    await runInDurableObject(stub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
      state.storage.sql.exec(
        `INSERT INTO neon_awake_window (utc_date, last_hit_ms, awake_ms) VALUES (?, ?, 41400000)
         ON CONFLICT(utc_date) DO UPDATE SET awake_ms = 41400000`,
        utcDate,
        Date.now(),
      );
    });
    const neonCappedResp = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(neonCappedResp.status).toBe(200);
    expect(neonCappedResp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(neonCappedResp.headers.get("X-Fallback-Reason")).toBe("neon-awake-cap");
    expect((await getStats()).neonHits).toBe(statsBefore.neonHits);
  });

  it("disambiguates app 403 JSON (pass-through) vs Cloud Run HTML 403 (Tier-2 billing_paused) and aborts DO wake on 403", async () => {
    const typedEnv = env as unknown as EdgeEnv;
    const origFetch = globalThis.fetch;

    // 1. Direct proxy app RBAC 403 JSON passes through cleanly without tripping billing_paused
    const app403Env: EdgeEnv = {
      ...typedEnv,
      ORIGIN_URL: "https://origin-mock.example",
      ALLOW_LOOPBACK_ORIGIN: undefined,
    };

    const ctx1 = createExecutionContext();
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ error: "four_eyes_violation" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      })) as unknown as typeof fetch;

    const app403Resp = await worker.fetch(
      new Request("https://edge.actguard.test/api/actions/act-1/approve", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.71",
        },
        body: "{}",
      }),
      app403Env,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(app403Resp.status).toBe(403);
    expect(await app403Resp.json()).toEqual({ error: "four_eyes_violation" });

    // 2. Cloud Run HTML 403 trips billing_paused -> immediate Tier-2 200 fallback
    const ctx2 = createExecutionContext();
    globalThis.fetch = (async () =>
      new Response("<html><body>403 Billing Disabled</body></html>", {
        status: 403,
        headers: { "Content-Type": "text/html" },
      })) as unknown as typeof fetch;

    const cloudRun403Resp = await worker.fetch(
      new Request("https://edge.actguard.test/api/traces?trace_id=tr-1", {
        headers: { "CF-Connecting-IP": "198.51.100.72" },
      }),
      app403Env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(cloudRun403Resp.status).toBe(200);
    expect(cloudRun403Resp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(cloudRun403Resp.headers.get("X-Fallback-Reason")).toBe("billing-paused-403");

    // 3. 402 on API and non-JSON 404 on /healthz (-> /readyz) fail-fast to Tier-2 HTTP 200;
    //    plain-text 404 on /api/actions/act-1 passes through without poisoning billing_state;
    //    app {"error":"forbidden"} passes through as 403
    await runInDurableObject(
      typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global")),
      async (_instance: GlobalGateDO, state: DurableObjectState) => {
        state.storage.sql.exec("DELETE FROM billing_state;");
      },
    );
    const ctx402 = createExecutionContext();
    globalThis.fetch = (async () =>
      new Response("<html>402</html>", {
        status: 402,
        headers: { "Content-Type": "text/html" },
      })) as unknown as typeof fetch;

    const resp402 = await worker.fetch(
      new Request("https://edge.actguard.test/api/actions/act-1", {
        headers: { "CF-Connecting-IP": "198.51.100.142" },
      }),
      app403Env,
      ctx402,
    );
    await waitOnExecutionContext(ctx402);
    expect(resp402.status).toBe(200);
    expect(resp402.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(resp402.headers.get("X-Fallback-Reason")).toBe("billing-paused-403");

    await runInDurableObject(
      typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global")),
      async (_instance: GlobalGateDO, state: DurableObjectState) => {
        state.storage.sql.exec("DELETE FROM billing_state;");
      },
    );
    const ctxHealth404 = createExecutionContext();
    let healthProbeUrl = "";
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      healthProbeUrl = input instanceof Request ? input.url : String(input);
      return new Response("<html>404</html>", {
        status: 404,
        headers: { "Content-Type": "text/html" },
      });
    }) as unknown as typeof fetch;

    const health404Resp = await worker.fetch(
      new Request("https://edge.actguard.test/healthz", {
        headers: { "CF-Connecting-IP": "198.51.100.144" },
      }),
      app403Env,
      ctxHealth404,
    );
    await waitOnExecutionContext(ctxHealth404);
    expect(health404Resp.status).toBe(200);
    expect(health404Resp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(health404Resp.headers.get("X-Fallback-Reason")).toBe("billing-paused-403");
    expect(healthProbeUrl.endsWith("/readyz")).toBe(true);

    // Non-health plain-text 404 passes through with X-Demo-Runtime: live-origin and does NOT poison billing_state
    await runInDurableObject(
      typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global")),
      async (_instance: GlobalGateDO, state: DurableObjectState) => {
        state.storage.sql.exec("DELETE FROM billing_state;");
      },
    );
    const ctxAction404 = createExecutionContext();
    globalThis.fetch = (async () =>
      new Response("action not found", {
        status: 404,
        headers: { "Content-Type": "text/plain" },
      })) as unknown as typeof fetch;

    const action404Resp = await worker.fetch(
      new Request("https://edge.actguard.test/api/actions/act-1", {
        headers: { "CF-Connecting-IP": "198.51.100.145" },
      }),
      app403Env,
      ctxAction404,
    );
    await waitOnExecutionContext(ctxAction404);
    expect(action404Resp.status).toBe(404);
    expect(action404Resp.headers.get("X-Demo-Runtime")).toBe("live-origin");
    expect(action404Resp.headers.get("Cache-Control")).toBe("no-store");
    expect(await action404Resp.text()).toBe("action not found");

    const fbAfterNonHealth404 = (await (
      await typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global")).fetch(
        "https://gate/fallback-status",
      )
    ).json()) as { billing_paused: boolean };
    expect(fbAfterNonHealth404.billing_paused).toBe(false);

    await runInDurableObject(
      typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global")),
      async (_instance: GlobalGateDO, state: DurableObjectState) => {
        state.storage.sql.exec("DELETE FROM billing_state;");
      },
    );
    const ctxForbidden = createExecutionContext();
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ error: "forbidden" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      })) as unknown as typeof fetch;
    const appForbiddenResp = await worker.fetch(
      new Request("https://edge.actguard.test/api/chaos/run", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.73",
        },
        body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
      }),
      app403Env,
      ctxForbidden,
    );
    await waitOnExecutionContext(ctxForbidden);
    expect(appForbiddenResp.status).toBe(403);
    expect(await appForbiddenResp.json()).toEqual({ error: "forbidden" });

    // 4. GlobalGateDO /wake probe aborts immediately on 403 and sets billing_paused
    const gateStub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    await runInDurableObject(gateStub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
      state.storage.sql.exec("DELETE FROM billing_state; DELETE FROM wake_state;");
    });
    let readyzCalls = 0;
    let lastProbeUrl = "";
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      readyzCalls += 1;
      lastProbeUrl = input instanceof Request ? input.url : String(input);
      return new Response("<html>403 Billing Disabled</html>", {
        status: 403,
        headers: { "Content-Type": "text/html" },
      });
    }) as unknown as typeof fetch;
    const wake403 = await gateStub.fetch("https://gate/wake", { method: "POST" });
    expect(wake403.status).toBe(202);
    for (let i = 0; i < 20; i++) {
      const st = (await (await gateStub.fetch("https://gate/fallback-status")).json()) as {
        billing_paused: boolean;
      };
      if (st.billing_paused) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    const fbAfterWake = (await (await gateStub.fetch("https://gate/fallback-status")).json()) as {
      billing_paused: boolean;
      last_status: number;
    };
    expect(fbAfterWake.billing_paused).toBe(true);
    expect(fbAfterWake.last_status).toBe(403);
    expect(readyzCalls).toBe(1);
    expect(lastProbeUrl.endsWith("/readyz")).toBe(true);

    globalThis.fetch = origFetch;
  });

  it("enforces Stripe 401 pre-RL/DO, separate 60/60s GET vs 6/60s mutation buckets, 300/day DO cap, expired HMAC 401, and 100% KV fallback across routes", async () => {
    const typedEnv = env as unknown as EdgeEnv;
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));

    // 1. 8 unsigned/invalid Stripe webhooks from same IP return 401 WITHOUT burning RL_IP (6/60s), GlobalGateDO, or origin
    for (let i = 0; i < 8; i++) {
      const bad = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.155",
          "Stripe-Signature": "t=1700000000,v1=" + "b".repeat(64),
        },
        body: JSON.stringify({ id: `evt_bad_${i}` }),
      });
      expect(bad.status).toBe(401);
    }
    const gateBefore = (await (await stub.fetch("https://gate/status")).json()) as {
      rate_window: unknown;
      daily_quota: unknown;
    };
    expect(gateBefore.rate_window).toBeNull();
    expect(gateBefore.daily_quota).toBeNull();
    expect((await getStats()).originHits).toBe(0);

    // Same IP can still execute POST /api/chaos/run (RL_IP 6/60s bucket was untouched)
    const afterInvalidStripe = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.155",
      },
      body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
    });
    expect(afterInvalidStripe.status).toBe(200);

    // 2. Separate GET (60/60s) vs mutation (6/60s) rate limits
    for (let i = 0; i < 6; i++) {
      const r = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.156",
        },
        body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
      });
      expect(r.status).toBe(200);
    }
    const mutBlocked = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.156",
      },
      body: JSON.stringify({ preset: "mcp_tool_smuggling" }),
    });
    expect(mutBlocked.status).toBe(429);

    // Exhausted mutation IP can still GET /api/traces
    const getAfterMutCap = await SELF.fetch("https://edge.actguard.test/api/traces?trace_id=tr-1", {
      headers: { "CF-Connecting-IP": "198.51.100.156" },
    });
    expect(getAfterMutCap.status).toBe(200);

    // Separate 60/60s GET bucket via DO read_rate_window when RL_READ_IP binding is omitted
    const noReadBindingEnv: EdgeEnv = { ...typedEnv, RL_READ_IP: undefined };
    for (let i = 0; i < 60; i++) {
      const ctx = createExecutionContext();
      const okGet = await worker.fetch(
        new Request("https://edge.actguard.test/api/traces?trace_id=tr-read", {
          headers: { "CF-Connecting-IP": "198.51.100.157" },
        }),
        noReadBindingEnv,
        ctx,
      );
      await waitOnExecutionContext(ctx);
      expect(okGet.status).toBe(200);
    }
    const ctx61 = createExecutionContext();
    const blockedGet = await worker.fetch(
      new Request("https://edge.actguard.test/api/traces?trace_id=tr-read", {
        headers: { "CF-Connecting-IP": "198.51.100.157" },
      }),
      noReadBindingEnv,
      ctx61,
    );
    await waitOnExecutionContext(ctx61);
    expect(blockedGet.status).toBe(429);
    expect(blockedGet.headers.get("Retry-After")).toBe("60");

    // 3. 300/UTC-day DO write quota triggers Tier-2 daily-write-cap HTTP 200
    const utcDate = new Date().toISOString().slice(0, 10);
    await runInDurableObject(stub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
      state.storage.sql.exec(
        `INSERT INTO daily_quota (utc_date, count) VALUES (?, 300)
         ON CONFLICT(utc_date) DO UPDATE SET count = 300`,
        utcDate,
      );
    });
    const statsBeforeDaily = await getStats();
    const dailyCapResp = await SELF.fetch("https://edge.actguard.test/api/chaos/run", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.158",
      },
      body: JSON.stringify({ preset: "concurrent_refund_hmac_rbac" }),
    });
    expect(dailyCapResp.status).toBe(200);
    expect(dailyCapResp.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
    expect(dailyCapResp.headers.get("X-Fallback-Reason")).toBe("daily-write-cap");
    expect((await getStats()).originHits).toBe(statsBeforeDaily.originHits);

    // 4. Expired HMAC on /api/internal/billing-fallback returns 401; FORCE_EDGE_FALLBACK=true serves 100% 200 across all routes
    const expiredInternalSig = await signHmacHeader(
      "fallback_hmac_test_secret_001",
      JSON.stringify({ force_edge_fallback: true }),
      Math.floor(Date.now() / 1000) - 600,
    );
    const expiredInternalResp = await SELF.fetch(
      "https://edge.actguard.test/api/internal/billing-fallback",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Fallback-Signature": expiredInternalSig,
        },
        body: JSON.stringify({ force_edge_fallback: true }),
      },
    );
    expect(expiredInternalResp.status).toBe(401);

    await typedEnv.FALLBACK_KV?.put("FORCE_EDGE_FALLBACK", "true");
    const statsBeforeKvAll = await getStats();
    const kvGetPaths = ["/healthz", "/api/snapshot", "/api/actions/act-1", "/api/traces?trace_id=tr-1"];
    for (const p of kvGetPaths) {
      const r = await SELF.fetch(`https://edge.actguard.test${p}`, {
        headers: { "CF-Connecting-IP": "198.51.100.159" },
      });
      expect(r.status).toBe(200);
      expect(r.headers.get("X-Demo-Runtime")).toBe("edge-fallback");
      expect(r.headers.get("X-Fallback-Reason")).toBe("kv-force");
    }
    const fuelResp = await SELF.fetch("https://edge.actguard.test/api/sandbox/wasi-probe", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "X-Sandbox-Role": "operator",
        "CF-Connecting-IP": "198.51.100.159",
      },
      body: JSON.stringify({ probe: "compute_fuel" }),
    });
    expect(fuelResp.status).toBe(200);
    expect(((await fuelResp.json()) as { status: string }).status).toBe("ok");

    const cleanTemporal = await SELF.fetch("https://edge.actguard.test/api/replay/temporal", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "X-Sandbox-Role": "operator",
        "CF-Connecting-IP": "198.51.100.159",
      },
      body: JSON.stringify({ inject_nondeterminism: false }),
    });
    expect(cleanTemporal.status).toBe(200);
    expect(((await cleanTemporal.json()) as { replayed: boolean }).replayed).toBe(true);
    expect((await getStats()).originHits).toBe(statsBeforeKvAll.originHits);
    expect((await getStats()).neonHits).toBe(statsBeforeKvAll.neonHits);
  });

  it("R1: enforces explicit allowlist (404 unknown, 405 wrong method, HEAD empty body) and 10x 404-flood anti-poisoning", async () => {
    const typedEnv = env as unknown as EdgeEnv;
    const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
    const statsBefore = await getStats();

    // 1. 10x 404-flood on unknown /api/* and unknown ConnectRPC method -> 404 JSON, 0 origin wakes, 0 billing poisoning
    for (let i = 1; i <= 10; i++) {
      const target =
        i === 10
          ? "https://edge.actguard.test/actguard.v1.ActGuardService/UnknownMethod"
          : i % 2 === 0
            ? "https://edge.actguard.test/api/unknown/route"
            : `https://edge.actguard.test/api/v1/nonexistent-probe-${i}`;
      const r = await SELF.fetch(target, {
        method: i === 10 ? "POST" : "GET",
        headers: { "CF-Connecting-IP": "198.51.100.211" },
      });
      expect(r.status).toBe(404);
      expect(r.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
      expect(r.headers.get("Cache-Control")).toBe("no-store");
      expect(r.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
      expect(r.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }

    const statsAfterFlood = await getStats();
    expect(statsAfterFlood.originHits).toBe(statsBefore.originHits);
    expect(statsAfterFlood.neonHits).toBe(statsBefore.neonHits);
    const fbStatus = (await (await stub.fetch("https://gate/fallback-status")).json()) as {
      billing_paused: boolean;
    };
    expect(fbStatus.billing_paused).toBe(false);

    // 2. Subsequent GET /api/snapshot & GET /healthz remain live-origin
    const snap = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(snap.status).toBe(200);
    expect(snap.headers.get("X-Demo-Runtime")).toBe("live-origin");

    const hz = await SELF.fetch("https://edge.actguard.test/healthz");
    expect(hz.status).toBe(200);
    expect(hz.headers.get("X-Demo-Runtime")).toBe("live-origin");

    // 3. 405 Method Not Allowed on known routes with Allow header and 0 origin hits
    const statsBefore405 = await getStats();
    for (const [method, path, expectedAllow] of [
      ["POST", "/api/snapshot", "GET, HEAD"],
      ["GET", "/api/chaos/run", "POST"],
      ["GET", "/actguard.v1.ActGuardService/SubmitAction", "POST"],
      ["GET", "/mcp", "POST"],
    ] as const) {
      const r = await SELF.fetch(`https://edge.actguard.test${path}`, { method });
      expect(r.status).toBe(405);
      expect(r.headers.get("Allow")).toBe(expectedAllow);
      expect(r.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
      expect(r.headers.get("Cache-Control")).toBe("no-store");
    }
    expect((await getStats()).originHits).toBe(statsBefore405.originHits);

    // 4. HEAD returns 200 with empty body on all read/health routes
    for (const path of [
      "/healthz",
      "/api/snapshot",
      "/api/traces?trace_id=tr-1",
      "/api/actions/act-1",
    ]) {
      const r = await SELF.fetch(`https://edge.actguard.test${path}`, { method: "HEAD" });
      expect(r.status).toBe(200);
      expect(await r.text()).toBe("");
    }

    // 5. Traversal & malformed percent-encoded action IDs return 404 JSON with 0 origin calls
    const statsBeforeBadIds = await getStats();
    for (const [method, path] of [
      ["GET", "/api/actions/%2e%2e%2freadyz"],
      ["GET", "/api/actions/%2e%2e"],
      ["POST", "/api/actions/%2e%2e/approve"],
      ["GET", "/api/actions/%ZZ"],
      ["GET", "/api/actions/.."],
    ] as const) {
      const r = await SELF.fetch(`https://edge.actguard.test${path}`, {
        method,
        headers: {
          "CF-Connecting-IP": "198.51.100.212",
          ...(method === "POST"
            ? { "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json" }
            : {}),
        },
        body: method === "POST" ? "{}" : undefined,
      });
      expect(r.status).toBe(404);
      expect(r.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
      expect(r.headers.get("Cache-Control")).toBe("no-store");
      expect(r.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
      expect(r.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }
    expect((await getStats()).originHits).toBe(statsBeforeBadIds.originHits);

    // Legitimate action IDs (UUID, hyphenated, underscored) still pass allowlist
    for (const validId of [
      "seed-act-001",
      "00000000-0000-4000-8000-000000000101",
      "act_123",
    ]) {
      const r = await SELF.fetch(`https://edge.actguard.test/api/actions/${validId}`);
      expect(r.status).toBe(200);
    }
  });
});
