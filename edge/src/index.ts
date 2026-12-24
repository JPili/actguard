import { neon, neonConfig } from "@neondatabase/serverless";
import { GlobalGateDO, isLoopbackUrl, type EdgeEnv } from "./global-gate-do.js";
import { runAivenKafkaHeartbeat, runKafkaHeartbeat } from "./kafka-heartbeat.js";

export { GlobalGateDO, runAivenKafkaHeartbeat, runKafkaHeartbeat, type EdgeEnv };

export type DemoRuntime = "live-origin" | "edge-fallback" | "warming-up" | "offline-simulator";
export type FallbackReason =
  | "kv-force"
  | "billing-paused-403"
  | "daily-write-cap"
  | "neon-awake-cap"
  | "origin-unreachable";

const SNAPSHOT_FRESH_MS = 15_000;
const SNAPSHOT_SWR_MS = 60_000;
const SNAPSHOT_CACHE_KEY = "GET:/api/snapshot";
const MAX_L1_CACHE_ENTRIES = 64;

const MAX_BROWSER_MUTATION_BYTES = 16_384;
const MAX_STRIPE_WEBHOOK_BYTES = 65_536;
const MAX_INTERNAL_FALLBACK_BYTES = 4_096;
const ORIGIN_FETCH_TIMEOUT_MS = 2_500;
const HEALTHZ_FETCH_TIMEOUT_MS = 2_000;
const HMAC_REPLAY_WINDOW_SECONDS = 300;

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

interface L1CacheEntry {
  payloadJson: string;
  cachedAtMs: number;
  etag: string;
}

const l1SnapshotCache = new Map<string, L1CacheEntry>();
let inFlightSnapshotRefresh: Promise<{ bodyText: string; runtime: DemoRuntime; reason?: FallbackReason }> | null = null;

export function resetL1CacheForTests(): void {
  l1SnapshotCache.clear();
}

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
    { "X-Demo-Runtime": "warming-up" },
  );
}

function fallbackJson(
  payload: unknown,
  reason: FallbackReason,
  extraHeaders?: Record<string, string>,
): Response {
  return apiJson(payload, 200, {
    "X-Demo-Runtime": "edge-fallback",
    "X-Fallback-Reason": reason,
    ...extraHeaders,
  });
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

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(message)),
  );
  let hex = "";
  for (const b of sig) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}

async function verifyTimestampedHmacHeader(
  headerValue: string | null,
  rawBody: string,
  secret: string | undefined,
  requiredPrefix?: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const trimmedSecret = secret?.trim() ?? "";
  if (!trimmedSecret || (requiredPrefix && !trimmedSecret.startsWith(requiredPrefix))) {
    return { ok: false, reason: "invalid_hmac_secret" };
  }
  if (!headerValue || headerValue.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }

  let timestamp = "";
  const v1Sigs: string[] = [];
  for (const part of headerValue.split(",")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const k = part.slice(0, eqIdx).trim();
    const v = part.slice(eqIdx + 1).trim();
    if (k === "t" && /^\d+$/.test(v)) {
      timestamp = v;
    } else if (k === "v1" && /^[0-9a-fA-F]{64}$/.test(v)) {
      v1Sigs.push(v.toLowerCase());
    }
  }

  if (!timestamp || v1Sigs.length === 0) {
    return { ok: false, reason: "malformed_signature" };
  }

  const tsNum = Number(timestamp);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > HMAC_REPLAY_WINDOW_SECONDS) {
    return { ok: false, reason: "signature_timestamp_expired" };
  }

  const expectedHex = await computeHmacSha256Hex(trimmedSecret, `${timestamp}.${rawBody}`);
  const matched = v1Sigs.some((sig) => constantTimeHexEqual(sig, expectedHex));
  return matched ? { ok: true } : { ok: false, reason: "signature_mismatch" };
}

async function computeEtag(payloadJson: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(payloadJson),
  );
  const bytes = new Uint8Array(digest).subarray(0, 8);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `W/"${hex}"`;
}

function setL1Cache(key: string, entry: L1CacheEntry): void {
  if (l1SnapshotCache.size >= MAX_L1_CACHE_ENTRIES && !l1SnapshotCache.has(key)) {
    const firstKey = l1SnapshotCache.keys().next().value;
    if (firstKey !== undefined) {
      l1SnapshotCache.delete(firstKey);
    }
  }
  l1SnapshotCache.set(key, entry);
}

async function getL1L2Cache(env: EdgeEnv, key: string): Promise<L1CacheEntry | null> {
  const l1 = l1SnapshotCache.get(key);
  if (l1) {
    return l1;
  }
  try {
    const stub = getGlobalGateStub(env);
    const resp = await stub.fetch(`https://gate/cache?key=${encodeURIComponent(key)}`, {
      method: "GET",
    });
    if (!resp.ok) {
      await resp.body?.cancel().catch(() => {});
      return null;
    }
    const data = (await resp.json()) as {
      hit?: boolean;
      cached_at_ms?: number;
      payload_json?: string;
      etag?: string;
    };
    if (data.hit && typeof data.payload_json === "string") {
      const entry: L1CacheEntry = {
        payloadJson: data.payload_json,
        cachedAtMs: Number(data.cached_at_ms ?? 0),
        etag: String(data.etag ?? ""),
      };
      setL1Cache(key, entry);
      return entry;
    }
  } catch {
    // Non-fatal L2 read failure.
  }
  return null;
}

async function writeThroughL1L2Cache(
  env: EdgeEnv,
  key: string,
  payloadJson: string,
  cachedAtMs = Date.now(),
): Promise<string> {
  const etag = await computeEtag(payloadJson);
  setL1Cache(key, { payloadJson, cachedAtMs, etag });
  try {
    const stub = getGlobalGateStub(env);
    const resp = await stub.fetch("https://gate/cache", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        key,
        cached_at_ms: cachedAtMs,
        payload_json: payloadJson,
        etag,
      }),
    });
    await resp.body?.cancel().catch(() => {});
  } catch {
    // Non-fatal L2 write failure.
  }
  return etag;
}

interface FallbackCheckResult {
  forceFallback: boolean;
  reason?: FallbackReason;
  neonCapped: boolean;
}

async function checkEdgeFallbackState(env: EdgeEnv): Promise<FallbackCheckResult> {
  try {
    if (env.FALLBACK_KV) {
      const kvVal = await env.FALLBACK_KV.get("FORCE_EDGE_FALLBACK");
      if (kvVal === "true") {
        return { forceFallback: true, reason: "kv-force", neonCapped: false };
      }
    }
  } catch {
    // Continue to DO check if KV transiently fails.
  }

  try {
    const stub = getGlobalGateStub(env);
    const resp = await stub.fetch("https://gate/fallback-status", { method: "GET" });
    if (resp.ok) {
      const status = (await resp.json()) as {
        billing_paused?: boolean;
        origin_unreachable?: boolean;
        neon_capped?: boolean;
      };
      if (status.billing_paused) {
        return {
          forceFallback: true,
          reason: "billing-paused-403",
          neonCapped: Boolean(status.neon_capped),
        };
      }
      if (status.origin_unreachable) {
        return {
          forceFallback: true,
          reason: "origin-unreachable",
          neonCapped: Boolean(status.neon_capped),
        };
      }
      return {
        forceFallback: false,
        neonCapped: Boolean(status.neon_capped),
      };
    }
    await resp.body?.cancel().catch(() => {});
  } catch {
    // Ignore DO status check errors.
  }

  return { forceFallback: false, neonCapped: false };
}

function buildEdgeFallbackSnapshotJson(reason: FallbackReason): string {
  const nowIso = new Date().toISOString();
  return JSON.stringify({
    actions: [
      {
        id: "edge-sim-act-001",
        idempotency_key: "idem-edge-sim-001",
        tenant_id: "sandbox",
        action_type: "stripe.refund",
        target_resource: "ch_edge_sim_001",
        amount_cents: 4500,
        currency: "USD",
        state: "COMPLETED",
        risk_tier: "WRITE_APPROVAL_REQUIRED",
        requester_id: "agent-alpha",
        approver_id: "operator-beta",
        attempt_count: 1,
        external_ref_id: "re_edge_sim_001",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        created_at: nowIso,
        updated_at: nowIso,
      },
    ],
    outbox_events: [
      {
        id: "1",
        aggregate_id: "edge-sim-act-001",
        topic: "actguard.actions.events",
        event_type: "ACTION_COMPLETED",
        status: "PUBLISHED",
        attempts: 1,
        created_at: nowIso,
      },
    ],
    otel_spans: [
      {
        seq_id: "1",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id: "00f067aa0ba902b7",
        parent_span_id: "",
        name: "actguard.edge_fallback.snapshot",
        service_name: "actguard-edge",
        status_code: "OK",
        attributes: { fallback_reason: reason },
        start_time_ns: String(Date.now() * 1_000_000),
        duration_ns: "1200000",
        created_at: nowIso,
      },
    ],
    chaos_runs: [
      {
        id: "chaos-edge-sim-001",
        preset: "concurrent_refund_hmac_rbac",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        passed: true,
        verdict: "PASS",
        duration_ms: 14,
        created_at: nowIso,
      },
    ],
    metrics: {
      total_actions: 1,
      in_flight: 0,
      needs_reconciliation: 0,
      completed: 1,
      rejected: 0,
    },
    runtime: "edge-fallback",
    fallback_reason: reason,
    generated_at: nowIso,
  });
}

function buildEdgeFallbackMutationResponse(
  pathname: string,
  parsedJson: unknown,
  request: Request,
  reason: FallbackReason,
): Response {
  const obj =
    typeof parsedJson === "object" && parsedJson !== null && !Array.isArray(parsedJson)
      ? (parsedJson as Record<string, unknown>)
      : {};

  if (pathname === "/api/sandbox/wasi-probe") {
    const role = (request.headers.get("X-Sandbox-Role") ?? "").trim().toLowerCase();
    if (role !== "operator") {
      return apiJson(
        { error: "forbidden", message: "X-Sandbox-Role: operator required" },
        403,
        { "X-Demo-Runtime": "edge-fallback", "X-Fallback-Reason": reason },
      );
    }
    const probe = typeof obj.probe === "string" ? obj.probe : "deny_host_fs";
    if (probe !== "deny_host_fs" && probe !== "compute_fuel") {
      return apiJson(
        { error: "invalid_probe", message: "probe must be deny_host_fs or compute_fuel" },
        400,
        { "X-Demo-Runtime": "edge-fallback", "X-Fallback-Reason": reason },
      );
    }
    return fallbackJson(
      probe === "deny_host_fs"
        ? {
            status: "blocked",
            escaped: false,
            exit_code: 77,
            fuel_used: 1200,
            runtime: "edge-sim",
          }
        : {
            status: "ok",
            escaped: false,
            exit_code: 0,
            fuel_used: 50000,
            runtime: "edge-sim",
          },
      reason,
    );
  }

  if (pathname === "/api/replay/temporal") {
    const role = (request.headers.get("X-Sandbox-Role") ?? "").trim().toLowerCase();
    if (role !== "operator") {
      return apiJson(
        { error: "forbidden", message: "X-Sandbox-Role: operator required" },
        403,
        { "X-Demo-Runtime": "edge-fallback", "X-Fallback-Reason": reason },
      );
    }
    const inject = Boolean(obj.inject_nondeterminism);
    return fallbackJson(
      inject
        ? {
            replayed: false,
            nondeterministic_error: true,
            error: "NonDeterministicError: workflow history mismatch at event 7",
            events_replayed: 7,
            sdk: "edge-sim",
          }
        : {
            replayed: true,
            nondeterministic_error: false,
            events_replayed: 14,
            sdk: "edge-sim",
          },
      reason,
    );
  }

  if (pathname === "/api/chaos/run") {
    const preset = typeof obj.preset === "string" ? obj.preset : "concurrent_refund_hmac_rbac";
    return fallbackJson(
      {
        run_id: `edge-sim-${Date.now()}`,
        preset,
        verdict: { passed: true },
        mode: "edge-fallback",
        fallback_reason: reason,
      },
      reason,
    );
  }

  if (pathname.startsWith("/api/actions")) {
    const actorId = (request.headers.get("X-Actor-Id") ?? "").trim();
    if (pathname.endsWith("/approve") && actorId === "requester-1") {
      return apiJson(
        { error: "four_eyes_violation", message: "Requester cannot approve own action" },
        403,
        { "X-Demo-Runtime": "edge-fallback", "X-Fallback-Reason": reason },
      );
    }
    return fallbackJson(
      {
        action: {
          id: "edge-sim-act-001",
          state: pathname.endsWith("/reject")
            ? "REJECTED"
            : pathname.endsWith("/rollback")
              ? "ROLLED_BACK"
              : "COMPLETED",
        },
        mode: "edge-fallback",
      },
      reason,
    );
  }

  if (pathname.startsWith("/actguard.v1.ActGuardService/")) {
    return fallbackJson(
      {
        actions: [],
        mode: "edge-fallback",
        fallback_reason: reason,
      },
      reason,
    );
  }

  if (pathname === "/mcp") {
    return fallbackJson(
      {
        jsonrpc: "2.0",
        id: obj.id ?? 1,
        result: {
          blocked: true,
          reason: "edge-sim-mcp-guard",
        },
      },
      reason,
    );
  }

  return fallbackJson({ ok: true, mode: "edge-fallback", fallback_reason: reason }, reason);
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

async function refreshSnapshotCache(
  env: EdgeEnv,
): Promise<{ bodyText: string; runtime: DemoRuntime; reason?: FallbackReason }> {
  if (inFlightSnapshotRefresh) {
    return inFlightSnapshotRefresh;
  }

  inFlightSnapshotRefresh = (async () => {
    // Mandatory pre-Neon checks: FALLBACK_KV + GlobalGateDO (billing_paused + 11.5h/d Neon awake cap)
    const fb = await checkEdgeFallbackState(env);
    if (fb.forceFallback && fb.reason !== "origin-unreachable") {
      const reason = fb.reason ?? "kv-force";
      return {
        bodyText: buildEdgeFallbackSnapshotJson(reason),
        runtime: "edge-fallback",
        reason,
      };
    }
    if (fb.neonCapped) {
      return {
        bodyText: buildEdgeFallbackSnapshotJson("neon-awake-cap"),
        runtime: "edge-fallback",
        reason: "neon-awake-cap",
      };
    }

    try {
      const gateStub = getGlobalGateStub(env);
      const neonResp = await gateStub.fetch("https://gate/neon/check-and-record", {
        method: "POST",
      });
      if (neonResp.ok) {
        const neonState = (await neonResp.json()) as { allowed?: boolean };
        if (neonState.allowed === false) {
          return {
            bodyText: buildEdgeFallbackSnapshotJson("neon-awake-cap"),
            runtime: "edge-fallback",
            reason: "neon-awake-cap",
          };
        }
      } else {
        await neonResp.body?.cancel().catch(() => {});
      }
    } catch {
      // Proceed cautiously if DO check fails transiently.
    }

    const bodyText = await fetchNeonSnapshotJson(env);
    await writeThroughL1L2Cache(env, SNAPSHOT_CACHE_KEY, bodyText, Date.now());
    return { bodyText, runtime: "live-origin" };
  })();

  try {
    return await inFlightSnapshotRefresh;
  } finally {
    inFlightSnapshotRefresh = null;
  }
}

async function handleSnapshot(env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
  // Check FORCE_EDGE_FALLBACK / billing_paused BEFORE serving or refreshing Neon
  const fb = await checkEdgeFallbackState(env);
  if (fb.forceFallback && fb.reason !== "origin-unreachable") {
    const reason = fb.reason ?? "kv-force";
    return fallbackJson(JSON.parse(buildEdgeFallbackSnapshotJson(reason)), reason, {
      "X-Edge-Cache": "FALLBACK",
    });
  }

  const cached = await getL1L2Cache(env, SNAPSHOT_CACHE_KEY);
  if (cached) {
    const ageMs = cached.cachedAtMs > 0 ? Math.max(0, Date.now() - cached.cachedAtMs) : SNAPSHOT_SWR_MS;

    if (ageMs < SNAPSHOT_FRESH_MS) {
      return applySecurityHeaders(
        new Response(cached.payloadJson, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Edge-Cache": "HIT",
            "X-Demo-Runtime": "live-origin",
            ...(cached.etag ? { ETag: cached.etag } : {}),
          },
        }),
        true,
      );
    }

    if (ageMs < SNAPSHOT_SWR_MS) {
      ctx.waitUntil(refreshSnapshotCache(env).catch(() => {}));
      return applySecurityHeaders(
        new Response(cached.payloadJson, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Edge-Cache": "STALE",
            "X-Demo-Runtime": "live-origin",
            ...(cached.etag ? { ETag: cached.etag } : {}),
          },
        }),
        true,
      );
    }
  }

  try {
    const refreshed = await refreshSnapshotCache(env);
    const headers: Record<string, string> = {
      "Content-Type": "application/json; charset=utf-8",
      "X-Edge-Cache": refreshed.runtime === "edge-fallback" ? "FALLBACK" : "MISS",
      "X-Demo-Runtime": refreshed.runtime,
    };
    if (refreshed.reason) {
      headers["X-Fallback-Reason"] = refreshed.reason;
    }
    return applySecurityHeaders(
      new Response(refreshed.bodyText, {
        status: 200,
        headers,
      }),
      true,
    );
  } catch {
    return fallbackJson(
      JSON.parse(buildEdgeFallbackSnapshotJson("origin-unreachable")),
      "origin-unreachable",
      { "X-Edge-Cache": "FALLBACK" },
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

async function isStructuredAppErrorJson(
  resp: Response,
): Promise<{ isAppError: boolean; bodyText: string }> {
  const ct = (resp.headers.get("Content-Type") ?? "").toLowerCase();
  const bodyText = await resp.text();
  if (!ct.includes("application/json")) {
    return { isAppError: false, bodyText };
  }
  try {
    const parsed = JSON.parse(bodyText) as Record<string, unknown> | null;
    const hasAppKey =
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      (("error" in parsed && Boolean(parsed.error)) ||
        ("error_code" in parsed && Boolean(parsed.error_code)));
    return { isAppError: hasAppKey, bodyText };
  } catch {
    return { isAppError: false, bodyText };
  }
}

async function recordBillingPaused(env: EdgeEnv, status: number): Promise<void> {
  try {
    const stub = getGlobalGateStub(env);
    const resp = await stub.fetch("https://gate/billing-pause", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status, reason: "billing-paused-403" }),
    });
    await resp.body?.cancel().catch(() => {});
  } catch {
    // Non-fatal
  }
}

async function handleHealthz(env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
  const fb = await checkEdgeFallbackState(env);
  if (fb.forceFallback && fb.reason !== "origin-unreachable") {
    return fallbackJson(
      { status: "ok", mode: "edge-fallback", fallback_reason: fb.reason },
      fb.reason ?? "kv-force",
    );
  }

  if (!hasValidOriginUrl(env)) {
    return warmingUpResponse();
  }

  if (fb.forceFallback) {
    return fallbackJson(
      { status: "ok", mode: "edge-fallback", fallback_reason: fb.reason },
      fb.reason ?? "origin-unreachable",
    );
  }

  try {
    const originUrl = `${env.ORIGIN_URL.replace(/\/+$/, "")}/readyz`;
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
            "X-Demo-Runtime": "live-origin",
          },
        }),
        true,
      );
    }

    if (resp.status === 402 || resp.status === 403 || resp.status === 404) {
      await resp.body?.cancel().catch(() => {});
      await recordBillingPaused(env, resp.status);
      return fallbackJson(
        { status: "ok", mode: "edge-fallback", fallback_reason: "billing-paused-403" },
        "billing-paused-403",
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
  fallbackFactory?: (reason: FallbackReason) => Response,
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

  const upstreamMethod = request.method === "HEAD" ? "GET" : request.method;

  try {
    const resp = await fetch(target, {
      method: upstreamMethod,
      headers: forwardHeaders,
      body: bodyBytes !== undefined ? bodyBytes : undefined,
      signal: AbortSignal.timeout(effectiveTimeoutMs),
    });

    if (resp.status === 402) {
      await resp.body?.cancel().catch(() => {});
      await recordBillingPaused(env, 402);
      return fallbackFactory
        ? fallbackFactory("billing-paused-403")
        : fallbackJson({ status: "ok", mode: "edge-fallback" }, "billing-paused-403");
    }

    if (resp.status === 403) {
      const check = await isStructuredAppErrorJson(resp);
      if (!check.isAppError) {
        await recordBillingPaused(env, 403);
        return fallbackFactory
          ? fallbackFactory("billing-paused-403")
          : fallbackJson({ status: "ok", mode: "edge-fallback" }, "billing-paused-403");
      }
      const passHeaders = new Headers(resp.headers);
      passHeaders.set("X-Demo-Runtime", "live-origin");
      return applySecurityHeaders(
        new Response(check.bodyText, {
          status: 403,
          statusText: resp.statusText,
          headers: passHeaders,
        }),
        true,
      );
    }

    if (resp.status === 404) {
      const bodyText = await resp.text();
      const passHeaders = new Headers(resp.headers);
      passHeaders.set("X-Demo-Runtime", "live-origin");
      return applySecurityHeaders(
        new Response(bodyText, {
          status: 404,
          statusText: resp.statusText,
          headers: passHeaders,
        }),
        true,
      );
    }

    if (resp.status === 502 || resp.status === 503 || resp.status === 504) {
      await resp.body?.cancel().catch(() => {});
      ctx.waitUntil(triggerSingleFlightWake(env).catch(() => {}));
      return warmingUpResponse();
    }

    const liveHeaders = new Headers(resp.headers);
    liveHeaders.set("X-Demo-Runtime", "live-origin");
    return applySecurityHeaders(
      new Response(resp.body, {
        status: resp.status,
        statusText: resp.statusText,
        headers: liveHeaders,
      }),
      true,
    );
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

  // Constant-time HMAC-SHA256 verification BEFORE RL_IP / GlobalGateDO / origin fetch
  const rawText = new TextDecoder().decode(rawBytes);
  const sigCheck = await verifyTimestampedHmacHeader(
    request.headers.get("Stripe-Signature"),
    rawText,
    env.STRIPE_TEST_WEBHOOK_SECRET,
    "whsec_test_",
  );
  if (!sigCheck.ok) {
    return apiJson({ error: sigCheck.reason }, 401);
  }

  const fb = await checkEdgeFallbackState(env);
  if (fb.forceFallback) {
    return fallbackJson(
      { disposition: "ACCEPTED", mode: "edge-fallback" },
      fb.reason ?? "kv-force",
    );
  }

  return proxyToOrigin(request, env, ctx, rawBytes, ORIGIN_FETCH_TIMEOUT_MS, (reason) =>
    fallbackJson({ disposition: "ACCEPTED", mode: "edge-fallback" }, reason),
  );
}

async function handleInternalBillingFallback(
  request: Request,
  env: EdgeEnv,
): Promise<Response> {
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase().trim();
  if (!contentType.startsWith("application/json")) {
    return apiJson({ error: "unsupported_media_type" }, 415);
  }

  if (exceedsDeclaredContentLength(request, MAX_INTERNAL_FALLBACK_BYTES)) {
    return apiJson({ error: "payload_too_large", max_bytes: MAX_INTERNAL_FALLBACK_BYTES }, 413);
  }

  let rawBytes: Uint8Array<ArrayBuffer>;
  try {
    rawBytes = await readStreamWithCap(request.body, MAX_INTERNAL_FALLBACK_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return apiJson({ error: "payload_too_large", max_bytes: MAX_INTERNAL_FALLBACK_BYTES }, 413);
    }
    return apiJson({ error: "invalid_request_body" }, 400);
  }

  const rawText = new TextDecoder().decode(rawBytes);
  const sigCheck = await verifyTimestampedHmacHeader(
    request.headers.get("X-Fallback-Signature"),
    rawText,
    env.FALLBACK_HMAC_SECRET,
  );
  if (!sigCheck.ok) {
    return apiJson({ error: sigCheck.reason }, 401);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return apiJson({ error: "invalid_json" }, 400);
  }

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    typeof (parsed as { force_edge_fallback?: unknown }).force_edge_fallback !== "boolean"
  ) {
    return apiJson({ error: "invalid_force_edge_fallback_flag" }, 400);
  }

  const force = (parsed as { force_edge_fallback: boolean }).force_edge_fallback;
  if (!env.FALLBACK_KV) {
    return apiJson({ error: "fallback_kv_unconfigured" }, 503);
  }

  await env.FALLBACK_KV.put("FORCE_EDGE_FALLBACK", force ? "true" : "false");
  return apiJson({ ok: true, force_edge_fallback: force }, 200);
}

async function checkReadRateLimit(request: Request, env: EdgeEnv): Promise<boolean> {
  const ipKey = (request.headers.get("CF-Connecting-IP") ?? "").trim() || "127.0.0.1";
  if (env.RL_READ_IP) {
    const res = await env.RL_READ_IP.limit({ key: ipKey });
    return res.success;
  }
  const stub = getGlobalGateStub(env);
  const resp = await stub.fetch("https://gate/read-limit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip: ipKey }),
  });
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => {});
    return true;
  }
  const data = (await resp.json()) as { success?: boolean };
  return data.success !== false;
}

async function handleReadProxy(
  request: Request,
  url: URL,
  env: EdgeEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  const allowed = await checkReadRateLimit(request, env);
  if (!allowed) {
    return apiJson(
      { error: "read_rate_limit_exceeded", retry_after: 60 },
      429,
      { "Retry-After": "60" },
    );
  }

  const fb = await checkEdgeFallbackState(env);
  if (fb.forceFallback) {
    const reason = fb.reason ?? "kv-force";
    if (url.pathname.startsWith("/api/actions")) {
      return fallbackJson(
        { action: { id: "edge-sim-act-001", state: "COMPLETED" }, mode: "edge-fallback" },
        reason,
      );
    }
    return fallbackJson(
      { trace_id: url.searchParams.get("trace_id") ?? "edge-sim", spans: [], mode: "edge-fallback" },
      reason,
    );
  }

  return proxyToOrigin(request, env, ctx, undefined, ORIGIN_FETCH_TIMEOUT_MS, (reason) => {
    if (url.pathname.startsWith("/api/actions")) {
      return fallbackJson(
        { action: { id: "edge-sim-act-001", state: "COMPLETED" }, mode: "edge-fallback" },
        reason,
      );
    }
    return fallbackJson(
      { trace_id: url.searchParams.get("trace_id") ?? "edge-sim", spans: [], mode: "edge-fallback" },
      reason,
    );
  });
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

  // 6. Check FALLBACK_KV / billing_paused BEFORE hitting DO write quota or origin
  const fb = await checkEdgeFallbackState(env);
  if (fb.forceFallback) {
    return buildEdgeFallbackMutationResponse(
      url.pathname,
      parsedJson,
      request,
      fb.reason ?? "kv-force",
    );
  }

  // 7. Global rate limit (30/60s + 300/UTC-day across all PoPs via GlobalGateDO, fail-closed)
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
  const gateJson = (await gateResp.json()) as { allowed?: boolean; reason?: string };
  if (gateJson.allowed === false) {
    return buildEdgeFallbackMutationResponse(
      url.pathname,
      parsedJson,
      request,
      "daily-write-cap",
    );
  }

  // 8. Forward to Go origin (<=2500ms timeout -> 202 warming_up if sleeping; Tier-2 fallback on 402/non-app 403/404)
  return proxyToOrigin(request, env, ctx, rawBytes, ORIGIN_FETCH_TIMEOUT_MS, (reason) =>
    buildEdgeFallbackMutationResponse(url.pathname, parsedJson, request, reason),
  );
}

const ALLOWED_ACTGUARD_RPC_METHODS = new Set([
  "SubmitAction",
  "GetAction",
  "ApproveAction",
  "RejectAction",
  "ReconcileAction",
  "RollbackAction",
  "GetSnapshot",
  "RunChaos",
]);

const ALLOWED_ACTION_SUB_OPERATIONS = new Set([
  "approve",
  "reject",
  "reconcile",
  "rollback",
]);

const SAFE_ACTION_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

function isSafeActionIdSegment(rawSegment: string): boolean {
  if (!SAFE_ACTION_ID_RE.test(rawSegment)) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(rawSegment);
    return SAFE_ACTION_ID_RE.test(decoded);
  } catch {
    return false;
  }
}

function matchAllowedActGuardMethods(pathname: string): readonly string[] | null {
  switch (pathname) {
    case "/healthz":
    case "/api/snapshot":
    case "/api/traces":
      return ["GET", "HEAD"];
    case "/api/actions":
    case "/api/chaos/run":
    case "/api/sandbox/wasi-probe":
    case "/api/replay/temporal":
    case "/api/webhooks/stripe":
    case "/api/internal/billing-fallback":
    case "/mcp":
      return ["POST"];
    default:
      break;
  }
  if (pathname.startsWith("/api/actions/")) {
    const rest = pathname.slice("/api/actions/".length);
    const parts = rest.split("/");
    const actionId = parts[0] ?? "";
    const subOp = parts[1] ?? "";
    if (!isSafeActionIdSegment(actionId)) {
      return null;
    }
    if (parts.length === 1) {
      return ["GET", "HEAD"];
    }
    if (
      parts.length === 2 &&
      ALLOWED_ACTION_SUB_OPERATIONS.has(subOp)
    ) {
      return ["POST"];
    }
    return null;
  }
  if (pathname.startsWith("/actguard.v1.ActGuardService/")) {
    const rpcMethod = pathname.slice("/actguard.v1.ActGuardService/".length);
    return ALLOWED_ACTGUARD_RPC_METHODS.has(rpcMethod) ? ["POST"] : null;
  }
  return null;
}

function isEdgeNamespacePath(pathname: string): boolean {
  return (
    pathname.startsWith("/api/") ||
    pathname === "/healthz" ||
    pathname === "/mcp" ||
    pathname.startsWith("/mcp/") ||
    pathname.startsWith("/actguard.v1.ActGuardService/")
  );
}

async function stripBodyIfHead(method: string, response: Response): Promise<Response> {
  if (method !== "HEAD" || response.body === null) {
    return response;
  }
  await response.body.cancel().catch(() => {});
  return new Response(null, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

export default {
  async fetch(
    request: Request,
    env: EdgeEnv,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (isEdgeNamespacePath(url.pathname)) {
      const allowedMethods = matchAllowedActGuardMethods(url.pathname);
      if (!allowedMethods) {
        return stripBodyIfHead(request.method, apiJson({ error: "not_found" }, 404));
      }
      if (!allowedMethods.includes(request.method)) {
        return stripBodyIfHead(
          request.method,
          apiJson({ error: "method_not_allowed" }, 405, {
            Allow: allowedMethods.join(", "),
          }),
        );
      }

      const isGetOrHead = request.method === "GET" || request.method === "HEAD";

      if (isGetOrHead && url.pathname === "/healthz") {
        return stripBodyIfHead(request.method, await handleHealthz(env, ctx));
      }

      if (isGetOrHead && url.pathname === "/api/snapshot") {
        return stripBodyIfHead(request.method, await handleSnapshot(env, ctx));
      }

      if (request.method === "POST" && url.pathname === "/api/internal/billing-fallback") {
        return handleInternalBillingFallback(request, env);
      }

      if (request.method === "POST" && url.pathname === "/api/webhooks/stripe") {
        return handleStripeWebhook(request, env, ctx);
      }

      if (MUTATION_METHODS.has(request.method)) {
        return handleBrowserMutation(request, url, env, ctx);
      }

      if (isGetOrHead && (url.pathname.startsWith("/api/actions/") || url.pathname === "/api/traces")) {
        return stripBodyIfHead(request.method, await handleReadProxy(request, url, env, ctx));
      }

      return stripBodyIfHead(
        request.method,
        apiJson({ error: "method_not_allowed" }, 405, {
          Allow: allowedMethods.join(", "),
        }),
      );
    }

    const assetResp = await env.ASSETS.fetch(request);
    return stripBodyIfHead(request.method, applySecurityHeaders(assetResp, false));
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
