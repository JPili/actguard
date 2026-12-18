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

beforeEach(async () => {
  await resetHarness();
  const typedEnv = env as unknown as EdgeEnv;
  const stub = typedEnv.GLOBAL_GATE.get(typedEnv.GLOBAL_GATE.idFromName("global"));
  await runInDurableObject(stub, async (_instance: GlobalGateDO, state: DurableObjectState) => {
    state.storage.sql.exec("DELETE FROM rate_window; DELETE FROM wake_state;");
  });
  const cache = (caches as unknown as { default: Cache }).default;
  await cache.delete(new Request("https://actguard-edge-cache.internal/api/snapshot"));
});

describe("ActGuard Cloudflare Edge Gateway & GlobalGateDO", () => {
  it("GET /api/snapshot queries Neon via HTTPS with manual SWR cache and 0 origin wakes", async () => {
    const first = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(first.status).toBe(200);
    expect(first.headers.get("X-Edge-Cache")).toBe("MISS");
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

    // Second hit within 15s returns HIT with 0 extra Neon queries
    const second = await SELF.fetch("https://edge.actguard.test/api/snapshot");
    expect(second.status).toBe(200);
    expect(second.headers.get("X-Edge-Cache")).toBe("HIT");

    const statsAfterSecond = await getStats();
    expect(statsAfterSecond.neonHits).toBe(5);
    expect(statsAfterSecond.originHits).toBe(0);

    // Seed 20s-old cached entry -> returns STALE immediately and triggers waitUntil refresh
    const cache = (caches as unknown as { default: Cache }).default;
    await cache.put(
      new Request("https://actguard-edge-cache.internal/api/snapshot"),
      new Response(JSON.stringify({ stale_seed: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=120",
          "X-Cached-At": String(Date.now() - 20_000),
        },
      }),
    );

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

  it("exempts /api/webhooks/stripe from Sec-Fetch-Site, enforces 64KB cap, proxies reads, and runs 12h Cron without waking origin", async () => {
    const stripeOk = await SELF.fetch("https://edge.actguard.test/api/webhooks/stripe", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": "t=1734400000,v1=" + "a".repeat(64),
      },
      body: JSON.stringify({ id: "evt_1" }),
    });
    expect(stripeOk.status).toBe(200);

    const statsAfterStripe = await getStats();
    expect(statsAfterStripe.lastStripeSignature).toContain("t=1734400000");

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
});
