import { neon, neonConfig } from "@neondatabase/serverless";
import { GlobalGateDO, isLoopbackUrl, type EdgeEnv } from "./global-gate-do.js";
import { runAivenKafkaHeartbeat, runKafkaHeartbeat } from "./kafka-heartbeat.js";

export { GlobalGateDO, runAivenKafkaHeartbeat, runKafkaHeartbeat, type EdgeEnv };

const SNAPSHOT_FRESH_MS = 15_000;
const SNAPSHOT_SWR_MS = 60_000;
const SNAPSHOT_CACHE_URL = "https://actguard-edge-cache.internal/api/snapshot";

const MAX_BROWSER_MUTATION_BYTES = 16_384;
const MAX_STRIPE_WEBHOOK_BYTES = 65_536;
const ORIGIN_FETCH_TIMEOUT_MS = 2_500;
const HEALTHZ_FETCH_TIMEOUT_MS = 2_000;

const ALLOWED_CHAOS_PRESETS = new Set([
  "concurrent_refund_hmac_rbac",
  "midflight_crash_reconcile",
  "mcp_tool_smuggling",
]);

const MUTATION_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

const STRIPPED_UPSTREAM_HEADERS = [
  "Server",
  "X-Powered-By",
  "Via",
  "X-Origin-Secret",
  "Set-Cookie",
];

let inFlightSnapshotRefresh: Promise<string> | null = null;

function applySecurityHeaders(response: Response, isApiOrHealth: boolean): Response {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set(
    "Strict-Transport-Security",
    "max-age=63072000; includeSubDomains; preload",
  );

  if (isApiOrHealth) {
    for (const h of STRIPPED_UPSTREAM_HEADERS) {
      headers.delete(h);
    }
    headers.set("Content-Security-Policy", "default-src 'none'");
    headers.set("Cache-Control", "no-store");
  } else {
    const ct = headers.get("Content-Type") ?? "";
    if (ct.includes("text/html") || !headers.has("Content-Security-Policy")) {
      headers.set(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; connect-src 'self'",
      );
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function apiJson(
  payload: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return applySecurityHeaders(
    new Response(JSON.stringify(payload), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    }),
    true,
  );
}

function warmingUpResponse(): Response {
  return apiJson(
    {
      status: "warming_up",
      retry_after_ms: 3000,
    },
    202,
  );
}

function getGlobalGateStub(env: EdgeEnv): DurableObjectStub<GlobalGateDO> {
  const id = env.GLOBAL_GATE.idFromName("global");
  return env.GLOBAL_GATE.get(id);
}

function triggerSingleFlightWake(env: EdgeEnv): Promise<Response> {
  const stub = getGlobalGateStub(env);
  return stub.fetch("https://gate/wake", { method: "POST" });
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("payload_too_large");
  }
}

async function readStreamWithCap(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!body) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function fetchNeonSnapshotJson(env: EdgeEnv): Promise<string> {
  if (!env.NEON_DATABASE_URL) {
    throw new Error("NEON_DATABASE_URL is not configured");
  }

  if (env.NEON_FETCH_ENDPOINT) {
    neonConfig.fetchEndpoint = env.NEON_FETCH_ENDPOINT;
  }

  const sql = neon(env.NEON_DATABASE_URL);

  const [actions, outboxEvents, otelSpans, chaosRuns, metricsRows] = await Promise.all([
    sql`
      SELECT
        id::text AS id,
        idempotency_key,
        tenant_id,
        action_type,
        target_resource,
        amount_cents::bigint AS amount_cents,
        currency,
        state,
        risk_tier,
        requester_id,
        approver_id,
        attempt_count,
        external_ref_id,
        trace_id,
        created_at,
        updated_at
      FROM actions
      ORDER BY created_at DESC
      LIMIT 50
    `,
    sql`
      SELECT
        id::text AS id,
        aggregate_id::text AS aggregate_id,
        topic,
        event_type,
        status,
        attempts,
        created_at
      FROM outbox_events
      ORDER BY id DESC
      LIMIT 50
    `,
    sql`
      SELECT
        seq_id::text AS seq_id,
        trace_id,
        span_id,
        parent_span_id,
        name,
        service_name,
        status_code,
        attributes,
        start_time_ns::text AS start_time_ns,
        duration_ns::text AS duration_ns,
        created_at
      FROM otel_spans
      ORDER BY seq_id DESC
      LIMIT 100
    `,
    sql`
      SELECT
        id::text AS id,
        preset,
        trace_id,
        passed,
        verdict,
        duration_ms,
        created_at
      FROM chaos_runs
      ORDER BY created_at DESC
      LIMIT 20
    `,
    sql`
      SELECT
        COUNT(*)::int AS total_actions,
        COUNT(*) FILTER (WHERE state = 'IN_FLIGHT')::int AS in_flight,
        COUNT(*) FILTER (WHERE state = 'NEEDS_RECONCILIATION')::int AS needs_reconciliation,
        COUNT(*) FILTER (WHERE state = 'COMPLETED')::int AS completed,
        COUNT(*) FILTER (WHERE state = 'REJECTED')::int AS rejected
      FROM actions
    `,
  ]);

  const m = (metricsRows[0] ?? {}) as Record<string, unknown>;
  const normalizedActions = actions.map((row) => ({
    ...row,
    amount_cents:
      typeof row.amount_cents === "string"
        ? Number(row.amount_cents)
        : (row.amount_cents ?? 0),
  }));

  const payload = {
    actions: normalizedActions,
    outbox_events: outboxEvents,
    otel_spans: otelSpans,
    chaos_runs: chaosRuns,
    metrics: {
      total_actions: Number(m.total_actions ?? 0),
      in_flight: Number(m.in_flight ?? 0),
      needs_reconciliation: Number(m.needs_reconciliation ?? 0),
      completed: Number(m.completed ?? 0),
      rejected: Number(m.rejected ?? 0),
    },
    generated_at: new Date().toISOString(),
  };

  return JSON.stringify(payload);
}

async function refreshSnapshotCache(env: EdgeEnv): Promise<string> {
  if (inFlightSnapshotRefresh) {
    return inFlightSnapshotRefresh;
  }

  inFlightSnapshotRefresh = (async () => {
    const bodyText = await fetchNeonSnapshotJson(env);
    const cache = caches.default;
    const cacheKey = new Request(SNAPSHOT_CACHE_URL, { method: "GET" });
    const cacheEntry = new Response(bodyText, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=120",
        "X-Cached-At": String(Date.now()),
      },
    });
    await cache.put(cacheKey, cacheEntry);
    return bodyText;
  })();

  try {
    return await inFlightSnapshotRefresh;
  } finally {
    inFlightSnapshotRefresh = null;
  }
}

async function handleSnapshot(env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
  const cache = caches.default;
  const cacheKey = new Request(SNAPSHOT_CACHE_URL, { method: "GET" });
  const cached = await cache.match(cacheKey);

  if (cached) {
    const cachedAt = Number(cached.headers.get("X-Cached-At") ?? "0");
    const ageMs = cachedAt > 0 ? Math.max(0, Date.now() - cachedAt) : SNAPSHOT_SWR_MS;

    if (ageMs < SNAPSHOT_FRESH_MS) {
      const bodyText = await cached.text();
      return applySecurityHeaders(
        new Response(bodyText, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Edge-Cache": "HIT",
          },
        }),
        true,
      );
    }

    if (ageMs < SNAPSHOT_SWR_MS) {
      const bodyText = await cached.text();
      ctx.waitUntil(refreshSnapshotCache(env).catch(() => {}));
      return applySecurityHeaders(
        new Response(bodyText, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Edge-Cache": "STALE",
          },
        }),
        true,
      );
    }
  }

  try {
    const bodyText = await refreshSnapshotCache(env);
    return applySecurityHeaders(
      new Response(bodyText, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Edge-Cache": "MISS",
        },
      }),
      true,
    );
  } catch {
    return apiJson(
      {
        error: "snapshot_unavailable",
        message: "Failed to query snapshot",
      },
      503,
    );
  }
}

function hasValidOriginUrl(env: EdgeEnv): boolean {
  if (!env.ORIGIN_URL) {
    return false;
  }
  if (env.ALLOW_LOOPBACK_ORIGIN !== "true" && isLoopbackUrl(env.ORIGIN_URL)) {
    return false;
  }
  try {
    const u = new URL(env.ORIGIN_URL);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function exceedsDeclaredContentLength(request: Request, maxBytes: number): boolean {
  const raw = request.headers.get("Content-Length");
  if (!raw) return false;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > maxBytes;
}

async function handleHealthz(env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
  if (!hasValidOriginUrl(env)) {
    return warmingUpResponse();
  }

  try {
    const originUrl = `${env.ORIGIN_URL.replace(/\/+$/, "")}/healthz`;
    const headers: Record<string, string> = {};
    if (env.ORIGIN_SECRET) {
      headers["X-Origin-Secret"] = env.ORIGIN_SECRET;
    }
    const resp = await fetch(originUrl, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(HEALTHZ_FETCH_TIMEOUT_MS),
    });

    if (resp.status === 200) {
      const body = await resp.text();
      return applySecurityHeaders(
        new Response(body, {
          status: 200,
          headers: {
            "Content-Type": resp.headers.get("Content-Type") ?? "application/json; charset=utf-8",
          },
        }),
        true,
      );
    }

    await resp.body?.cancel().catch(() => {});
  } catch {
    // Origin sleeping, timed out, or unreachable -> wake single-flight
  }

  ctx.waitUntil(triggerSingleFlightWake(env).catch(() => {}));
  return warmingUpResponse();
}

async function proxyToOrigin(
  request: Request,
  env: EdgeEnv,
  ctx: ExecutionContext,
  bodyBytes?: Uint8Array<ArrayBuffer>,
  timeoutMs = ORIGIN_FETCH_TIMEOUT_MS,
): Promise<Response> {
  if (!hasValidOriginUrl(env)) {
    return warmingUpResponse();
  }

  const effectiveTimeoutMs = Math.min(Math.max(100, timeoutMs), ORIGIN_FETCH_TIMEOUT_MS);
  const reqUrl = new URL(request.url);
  const target = `${env.ORIGIN_URL.replace(/\/+$/, "")}${reqUrl.pathname}${reqUrl.search}`;

  const forwardHeaders = new Headers();
  if (env.ORIGIN_SECRET) {
    forwardHeaders.set("X-Origin-Secret", env.ORIGIN_SECRET);
  }

  for (const headerName of [
    "Content-Type",
    "Accept",
    "Authorization",
    "X-Sandbox-Role",
    "X-Actor-Id",
    "Mcp-Session-Id",
    "Stripe-Signature",
    "Connect-Protocol-Version",
    "Traceparent",
  ]) {
    const val = request.headers.get(headerName);
    if (val) {
      forwardHeaders.set(headerName, val);
    }
  }

  try {
    const resp = await fetch(target, {
      method: request.method,
      headers: forwardHeaders,
      body: bodyBytes !== undefined ? bodyBytes : undefined,
      signal: AbortSignal.timeout(effectiveTimeoutMs),
    });

    if (resp.status === 502 || resp.status === 503 || resp.status === 504) {
      await resp.body?.cancel().catch(() => {});
      ctx.waitUntil(triggerSingleFlightWake(env).catch(() => {}));
      return warmingUpResponse();
    }

    return applySecurityHeaders(resp, true);
  } catch {
    ctx.waitUntil(triggerSingleFlightWake(env).catch(() => {}));
    return warmingUpResponse();
  }
}

async function handleStripeWebhook(
  request: Request,
  env: EdgeEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase().trim();
  if (!contentType.startsWith("application/json")) {
    return apiJson({ error: "unsupported_media_type" }, 415);
  }

  if (exceedsDeclaredContentLength(request, MAX_STRIPE_WEBHOOK_BYTES)) {
    return apiJson({ error: "payload_too_large", max_bytes: MAX_STRIPE_WEBHOOK_BYTES }, 413);
  }

  let rawBytes: Uint8Array<ArrayBuffer>;
  try {
    rawBytes = await readStreamWithCap(request.body, MAX_STRIPE_WEBHOOK_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return apiJson({ error: "payload_too_large", max_bytes: MAX_STRIPE_WEBHOOK_BYTES }, 413);
    }
    return apiJson({ error: "invalid_request_body" }, 400);
  }

  return proxyToOrigin(request, env, ctx, rawBytes, ORIGIN_FETCH_TIMEOUT_MS);
}

async function handleBrowserMutation(
  request: Request,
  url: URL,
  env: EdgeEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  // 1. Strict same-origin check (Sec-Fetch-Site + optional Origin match)
  if (request.headers.get("Sec-Fetch-Site") !== "same-origin") {
    return apiJson({ error: "forbidden_cross_site" }, 403);
  }
  const originHeader = request.headers.get("Origin");
  if (originHeader && originHeader !== url.origin) {
    return apiJson({ error: "forbidden_cross_site" }, 403);
  }

  // 2. Strict Content-Type check
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase().trim();
  const isConnectRpc = url.pathname.startsWith("/actguard.v1.ActGuardService/");
  const isJsonCt = contentType.startsWith("application/json");
  const isConnectJsonCt = contentType.startsWith("application/connect+json");

  if (!(isJsonCt || (isConnectRpc && isConnectJsonCt))) {
    return apiJson({ error: "unsupported_media_type" }, 415);
  }

  // 3. Declared + streaming 16,384-byte body cap (ignores spoofed small Content-Length)
  if (exceedsDeclaredContentLength(request, MAX_BROWSER_MUTATION_BYTES)) {
    return apiJson({ error: "payload_too_large", max_bytes: MAX_BROWSER_MUTATION_BYTES }, 413);
  }

  let rawBytes: Uint8Array<ArrayBuffer>;
  try {
    rawBytes = await readStreamWithCap(request.body, MAX_BROWSER_MUTATION_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return apiJson({ error: "payload_too_large", max_bytes: MAX_BROWSER_MUTATION_BYTES }, 413);
    }
    return apiJson({ error: "invalid_request_body" }, 400);
  }

  // Parse JSON body for application/json requests (and validate chaos preset)
  let parsedJson: unknown;
  if (isJsonCt && rawBytes.byteLength > 0) {
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(rawBytes);
      parsedJson = JSON.parse(text);
    } catch {
      return apiJson({ error: "invalid_json" }, 400);
    }
  }

  // 4. Per-PoP IP rate limit (6/60s/IP)
  const ipKey = (request.headers.get("CF-Connecting-IP") ?? "").trim() || "127.0.0.1";
  const rlResult = await env.RL_IP.limit({ key: ipKey });
  if (!rlResult.success) {
    return apiJson(
      { error: "ip_rate_limit_exceeded", retry_after: 60 },
      429,
      { "Retry-After": "60" },
    );
  }

  // 5. Preset allowlist on POST /api/chaos/run (checked before burning global DO quota)
  if (url.pathname === "/api/chaos/run") {
    const preset =
      typeof parsedJson === "object" && parsedJson !== null && "preset" in parsedJson
        ? (parsedJson as { preset?: unknown }).preset
        : undefined;
    if (typeof preset !== "string" || !ALLOWED_CHAOS_PRESETS.has(preset)) {
      return apiJson(
        {
          error: "invalid_chaos_preset",
          allowed: Array.from(ALLOWED_CHAOS_PRESETS),
        },
        400,
      );
    }
  }

  // 6. Global rate limit (30/60s across all PoPs via GlobalGateDO, fail-closed)
  const gateStub = getGlobalGateStub(env);
  const gateResp = await gateStub.fetch("https://gate/gate", { method: "POST" });
  if (gateResp.status === 429) {
    const retryAfter = gateResp.headers.get("Retry-After") ?? "60";
    const gateBody = await gateResp.text();
    return applySecurityHeaders(
      new Response(gateBody, {
        status: 429,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Retry-After": retryAfter,
        },
      }),
      true,
    );
  }
  if (!gateResp.ok) {
    await gateResp.body?.cancel().catch(() => {});
    return apiJson({ error: "rate_limiter_unavailable" }, 503);
  }
  await gateResp.body?.cancel().catch(() => {});

  // 7. Forward to Go origin (<=2500ms timeout -> 202 warming_up if sleeping)
  return proxyToOrigin(request, env, ctx, rawBytes, ORIGIN_FETCH_TIMEOUT_MS);
}

function isProtectedEdgePath(pathname: string): boolean {
  return (
    pathname.startsWith("/api/") ||
    pathname === "/healthz" ||
    pathname === "/mcp" ||
    pathname.startsWith("/actguard.v1.ActGuardService/")
  );
}

export default {
  async fetch(
    request: Request,
    env: EdgeEnv,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/healthz") {
      return handleHealthz(env, ctx);
    }

    if (request.method === "GET" && url.pathname === "/api/snapshot") {
      return handleSnapshot(env, ctx);
    }

    if (request.method === "POST" && url.pathname === "/api/webhooks/stripe") {
      return handleStripeWebhook(request, env, ctx);
    }

    if (MUTATION_METHODS.has(request.method) && isProtectedEdgePath(url.pathname)) {
      return handleBrowserMutation(request, url, env, ctx);
    }

    if (
      request.method === "GET" &&
      (url.pathname.startsWith("/api/actions/") || url.pathname === "/api/traces")
    ) {
      return proxyToOrigin(request, env, ctx, undefined, ORIGIN_FETCH_TIMEOUT_MS);
    }

    if (isProtectedEdgePath(url.pathname)) {
      return apiJson({ error: "method_not_allowed" }, 405);
    }

    const assetResp = await env.ASSETS.fetch(request);
    return applySecurityHeaders(assetResp, false);
  },

  async scheduled(
    _controller: ScheduledController,
    env: EdgeEnv,
    ctx: ExecutionContext,
  ): Promise<void> {
    // Sole suite-wide 12h Cron: refreshes Neon snapshot cache + executes provider-agnostic
    // TCP/TLS Kafka ApiVersions v0 broker probe (plus optional legacy self-heal) with 0 Render wakes.
    ctx.waitUntil(
      Promise.allSettled([
        refreshSnapshotCache(env),
        runKafkaHeartbeat(env),
      ]),
    );
  },
} satisfies ExportedHandler<EdgeEnv>;
