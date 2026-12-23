import { DurableObject } from "cloudflare:workers";
import type { KafkaHeartbeatEnv } from "./kafka-heartbeat.js";

export interface EdgeEnv extends KafkaHeartbeatEnv {
  ORIGIN_URL: string;
  ORIGIN_SECRET: string;
  NEON_DATABASE_URL: string;
  NEON_FETCH_ENDPOINT?: string;
  ALLOW_LOOPBACK_ORIGIN?: string;
  WAKE_MAX_MS?: string;
  WAKE_POLL_INTERVAL_MS?: string;
  DAILY_WRITE_QUOTA?: string;
  STRIPE_TEST_WEBHOOK_SECRET?: string;
  FALLBACK_HMAC_SECRET?: string;
  ASSETS: Fetcher;
  RL_IP: RateLimit;
  RL_READ_IP?: RateLimit;
  FALLBACK_KV?: KVNamespace;
  GLOBAL_GATE: DurableObjectNamespace<GlobalGateDO>;
}

export function isLoopbackUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) {
      return true;
    }
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "0.0.0.0" ||
      host.startsWith("127.")
    ) {
      return true;
    }
    // Cloudflare Workers rejects direct IPv4/IPv6 literal outbound fetches with error 1003.
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

const GLOBAL_LIMIT = 30;
const GLOBAL_WINDOW_MS = 60_000;
const READ_IP_LIMIT = 60;
const READ_IP_WINDOW_MS = 60_000;
const DEFAULT_DAILY_WRITE_QUOTA = 300;
export const NEON_AWAKE_CAP_MS = 41_400_000; // 11.5h / UTC day
const NEON_HIT_MAX_GAP_MS = 300_000; // 5m autosuspend window
const BILLING_PAUSE_COOLDOWN_MS = 60_000;
const UNREACHABLE_COOLDOWN_MS = 60_000;
const WAKE_COOLDOWN_MS = 15_000;
const WAKE_ACTIVE_TTL_MS = 60_000;
const DEFAULT_WAKE_MAX_MS = 45_000;
const DEFAULT_WAKE_POLL_INTERVAL_MS = 3_000;
const MAX_CACHE_ENTRIES = 64;

interface RateWindowRow {
  window_start_ms: number;
  count: number;
}

interface WakeStateRow {
  last_wake_ms: number;
  active: number;
  last_status: number;
}

interface DailyQuotaRow {
  utc_date: string;
  count: number;
}

interface NeonAwakeRow {
  utc_date: string;
  last_hit_ms: number;
  awake_ms: number;
}

interface BillingStateRow {
  paused: number;
  last_status: number;
  cooldown_until_ms: number;
  reason: string;
  unreachable_until_ms: number;
}

interface SnapshotCacheRow {
  cache_key: string;
  cached_at_ms: number;
  payload_json: string;
  etag: string;
}

function currentUtcDate(nowMs = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export class GlobalGateDO extends DurableObject<EdgeEnv> {
  private readonly sql: SqlStorage;
  private schemaReady = false;
  private wakeGeneration = 0;

  constructor(ctx: DurableObjectState, env: EdgeEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;

    ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
    });
  }

  private ensureSchema(): void {
    if (this.schemaReady) return;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS rate_window (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        window_start_ms INTEGER NOT NULL,
        count INTEGER NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS wake_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last_wake_ms INTEGER NOT NULL,
        active INTEGER NOT NULL,
        last_status INTEGER NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS snapshot_cache (
        cache_key TEXT PRIMARY KEY,
        cached_at_ms INTEGER NOT NULL,
        payload_json TEXT NOT NULL,
        etag TEXT NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS daily_quota (
        utc_date TEXT PRIMARY KEY,
        count INTEGER NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS neon_awake_window (
        utc_date TEXT PRIMARY KEY,
        last_hit_ms INTEGER NOT NULL,
        awake_ms INTEGER NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS billing_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        paused INTEGER NOT NULL,
        last_status INTEGER NOT NULL,
        cooldown_until_ms INTEGER NOT NULL,
        reason TEXT NOT NULL,
        unreachable_until_ms INTEGER NOT NULL
      );
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS read_rate_window (
        ip TEXT PRIMARY KEY,
        window_start_ms INTEGER NOT NULL,
        count INTEGER NOT NULL
      );
    `);
    this.schemaReady = true;
  }

  override async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/gate") {
      return this.handleGlobalGate();
    }

    if (request.method === "POST" && url.pathname === "/wake") {
      return this.handleSingleFlightWake();
    }

    if (request.method === "GET" && url.pathname === "/status") {
      return this.handleStatus();
    }

    if (request.method === "GET" && url.pathname === "/cache") {
      return this.handleCacheGet(url);
    }

    if (request.method === "PUT" && url.pathname === "/cache") {
      return this.handleCachePut(request);
    }

    if (request.method === "DELETE" && url.pathname === "/cache") {
      return this.handleCacheDelete(url);
    }

    if (request.method === "GET" && url.pathname === "/fallback-status") {
      return this.handleFallbackStatus();
    }

    if (request.method === "POST" && url.pathname === "/billing-pause") {
      return this.handleBillingPause(request);
    }

    if (request.method === "POST" && url.pathname === "/neon/check-and-record") {
      return this.handleNeonCheckAndRecord();
    }

    if (request.method === "POST" && url.pathname === "/read-limit") {
      return this.handleReadLimit(request);
    }

    if (request.method === "POST" && url.pathname === "/reset") {
      this.wakeGeneration += 1;
      this.sql.exec(
        "DELETE FROM rate_window; DELETE FROM wake_state; DELETE FROM snapshot_cache; DELETE FROM daily_quota; DELETE FROM neon_awake_window; DELETE FROM billing_state; DELETE FROM read_rate_window;",
      );
      return jsonResponse({ ok: true, wake_generation: this.wakeGeneration }, 200);
    }

    return jsonResponse({ error: "not_found" }, 404);
  }

  private getBillingState(now: number): {
    paused: boolean;
    last_status: number;
    cooldown_until_ms: number;
    reason: string;
    unreachable: boolean;
    unreachable_until_ms: number;
  } {
    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT paused, last_status, cooldown_until_ms, reason, unreachable_until_ms FROM billing_state WHERE id = 1",
      )
      .toArray();
    const row = rows[0] as unknown as BillingStateRow | undefined;
    if (!row) {
      return {
        paused: false,
        last_status: 200,
        cooldown_until_ms: 0,
        reason: "",
        unreachable: false,
        unreachable_until_ms: 0,
      };
    }
    const paused = row.paused === 1 && row.cooldown_until_ms > now;
    const unreachable = row.unreachable_until_ms > now;
    return {
      paused,
      last_status: Number(row.last_status ?? 200),
      cooldown_until_ms: Number(row.cooldown_until_ms ?? 0),
      reason: String(row.reason ?? ""),
      unreachable,
      unreachable_until_ms: Number(row.unreachable_until_ms ?? 0),
    };
  }

  private setBillingPaused(status: number, reason: string, now = Date.now()): void {
    const cooldownUntil = now + BILLING_PAUSE_COOLDOWN_MS;
    this.sql.exec(
      `INSERT INTO billing_state (id, paused, last_status, cooldown_until_ms, reason, unreachable_until_ms)
       VALUES (1, 1, ?, ?, ?, 0)
       ON CONFLICT(id) DO UPDATE SET
         paused = 1,
         last_status = excluded.last_status,
         cooldown_until_ms = excluded.cooldown_until_ms,
         reason = excluded.reason`,
      status,
      cooldownUntil,
      reason,
    );
  }

  private clearBillingAndUnreachable(): void {
    this.sql.exec(
      `INSERT INTO billing_state (id, paused, last_status, cooldown_until_ms, reason, unreachable_until_ms)
       VALUES (1, 0, 200, 0, '', 0)
       ON CONFLICT(id) DO UPDATE SET
         paused = 0,
         last_status = 200,
         cooldown_until_ms = 0,
         reason = '',
         unreachable_until_ms = 0`,
    );
  }

  private setOriginUnreachable(status: number, now = Date.now()): void {
    const until = now + UNREACHABLE_COOLDOWN_MS;
    this.sql.exec(
      `INSERT INTO billing_state (id, paused, last_status, cooldown_until_ms, reason, unreachable_until_ms)
       VALUES (1, 0, ?, 0, 'origin-unreachable', ?)
       ON CONFLICT(id) DO UPDATE SET
         last_status = excluded.last_status,
         unreachable_until_ms = excluded.unreachable_until_ms`,
      status,
      until,
    );
  }

  private handleGlobalGate(): Response {
    const now = Date.now();
    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT window_start_ms, count FROM rate_window WHERE id = 1",
      )
      .toArray();

    const current = rows[0] as unknown as RateWindowRow | undefined;

    if (!current || now - current.window_start_ms >= GLOBAL_WINDOW_MS) {
      this.sql.exec(
        `INSERT INTO rate_window (id, window_start_ms, count)
         VALUES (1, ?, 1)
         ON CONFLICT(id) DO UPDATE SET window_start_ms = excluded.window_start_ms, count = 1`,
        now,
      );
    } else if (current.count >= GLOBAL_LIMIT) {
      const retryAfter = Math.max(
        1,
        Math.ceil((current.window_start_ms + GLOBAL_WINDOW_MS - now) / 1000),
      );
      return jsonResponse(
        {
          error: "global_rate_limit_exceeded",
          retry_after: retryAfter,
          limit: GLOBAL_LIMIT,
        },
        429,
        { "Retry-After": String(retryAfter) },
      );
    } else {
      const nextCount = current.count + 1;
      this.sql.exec("UPDATE rate_window SET count = ? WHERE id = 1", nextCount);
    }

    // Enforce DAILY_WRITE_QUOTA (300/UTC-day) -> trips Tier-2 fallback on exhaustion
    const dailyLimit = parsePositiveInt(this.env.DAILY_WRITE_QUOTA, DEFAULT_DAILY_WRITE_QUOTA);
    const utcDate = currentUtcDate(now);
    this.sql.exec("DELETE FROM daily_quota WHERE utc_date < ?", utcDate);
    const dailyRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT utc_date, count FROM daily_quota WHERE utc_date = ?",
        utcDate,
      )
      .toArray();
    const dailyRow = dailyRows[0] as unknown as DailyQuotaRow | undefined;
    const currentDailyCount = dailyRow ? Number(dailyRow.count) : 0;

    if (currentDailyCount >= dailyLimit) {
      return jsonResponse(
        {
          allowed: false,
          reason: "daily-write-cap",
          daily_count: currentDailyCount,
          daily_limit: dailyLimit,
          utc_date: utcDate,
        },
        200,
      );
    }

    const nextDailyCount = currentDailyCount + 1;
    this.sql.exec(
      `INSERT INTO daily_quota (utc_date, count) VALUES (?, ?)
       ON CONFLICT(utc_date) DO UPDATE SET count = excluded.count`,
      utcDate,
      nextDailyCount,
    );

    const updatedRateRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT count FROM rate_window WHERE id = 1",
      )
      .toArray();
    const rateCount = Number((updatedRateRows[0] as unknown as { count: number } | undefined)?.count ?? 1);

    return jsonResponse(
      {
        allowed: true,
        remaining: Math.max(0, GLOBAL_LIMIT - rateCount),
        limit: GLOBAL_LIMIT,
        daily_count: nextDailyCount,
        daily_limit: dailyLimit,
      },
      200,
    );
  }

  private handleSingleFlightWake(): Response {
    const now = Date.now();
    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT last_wake_ms, active, last_status FROM wake_state WHERE id = 1",
      )
      .toArray();
    const current = rows[0] as unknown as WakeStateRow | undefined;

    const hasActiveProbe =
      current !== undefined &&
      current.active === 1 &&
      now - current.last_wake_ms < WAKE_ACTIVE_TTL_MS;
    const withinCooldown =
      current !== undefined &&
      current.last_wake_ms > 0 &&
      now - current.last_wake_ms < WAKE_COOLDOWN_MS;

    if (hasActiveProbe || withinCooldown) {
      return jsonResponse(
        {
          status: "warming_up",
          single_flight: true,
          started: false,
        },
        202,
      );
    }

    this.wakeGeneration += 1;
    const gen = this.wakeGeneration;

    this.sql.exec(
      `INSERT INTO wake_state (id, last_wake_ms, active, last_status)
       VALUES (1, ?, 1, 202)
       ON CONFLICT(id) DO UPDATE SET last_wake_ms = excluded.last_wake_ms, active = 1, last_status = 202`,
      now,
    );

    this.ctx.waitUntil(this.probeOriginUntilAwake(now, gen));

    return jsonResponse(
      {
        status: "warming_up",
        single_flight: true,
        started: true,
      },
      202,
    );
  }

  private async probeOriginUntilAwake(
    startedAtMs: number,
    expectedGen?: number,
  ): Promise<void> {
    const gen = expectedGen ?? this.wakeGeneration;
    const maxMs = parsePositiveInt(this.env.WAKE_MAX_MS, DEFAULT_WAKE_MAX_MS);
    const pollMs = parsePositiveInt(
      this.env.WAKE_POLL_INTERVAL_MS,
      DEFAULT_WAKE_POLL_INTERVAL_MS,
    );
    const deadline = startedAtMs + maxMs;

    try {
      if (this.wakeGeneration !== gen) {
        return;
      }
      if (
        !this.env.ORIGIN_URL ||
        (this.env.ALLOW_LOOPBACK_ORIGIN !== "true" && isLoopbackUrl(this.env.ORIGIN_URL))
      ) {
        if (this.wakeGeneration === gen) {
          this.sql.exec("UPDATE wake_state SET active = 0, last_status = 503 WHERE id = 1");
        }
        return;
      }

      const target = `${this.env.ORIGIN_URL.replace(/\/+$/, "")}/healthz`;
      const probeHeaders: Record<string, string> = {};
      if (this.env.ORIGIN_SECRET) {
        probeHeaders["X-Origin-Secret"] = this.env.ORIGIN_SECRET;
      }

      while (true) {
        if (this.wakeGeneration !== gen) {
          return;
        }
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) {
          this.setOriginUnreachable(503, Date.now());
          this.sql.exec("UPDATE wake_state SET active = 0, last_status = 503 WHERE id = 1");
          return;
        }

        let status = 503;
        try {
          const resp = await fetch(target, {
            method: "GET",
            headers: probeHeaders,
            signal: AbortSignal.timeout(Math.min(2_000, Math.max(50, remainingMs))),
          });
          status = resp.status;
          await resp.body?.cancel().catch(() => {});

          if (this.wakeGeneration !== gen) {
            return;
          }

          // Fail-fast on 402/403/404: /healthz is unauthenticated and never returns app RBAC errors.
          if (status === 402 || status === 403 || status === 404) {
            this.setBillingPaused(status, "billing-paused-403", Date.now());
            this.sql.exec(
              "UPDATE wake_state SET active = 0, last_status = ? WHERE id = 1",
              status,
            );
            return;
          }

          if (resp.ok) {
            this.clearBillingAndUnreachable();
            this.sql.exec(
              "UPDATE wake_state SET active = 0, last_status = ? WHERE id = 1",
              status,
            );
            return;
          }
        } catch {
          status = 503;
        }

        if (this.wakeGeneration !== gen) {
          return;
        }

        const elapsed = Date.now() - startedAtMs;
        if (elapsed >= maxMs) {
          this.setOriginUnreachable(status, Date.now());
          this.sql.exec(
            "UPDATE wake_state SET active = 0, last_status = ? WHERE id = 1",
            status,
          );
          return;
        }

        await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, maxMs - elapsed)));
      }
    } catch {
      if (this.wakeGeneration !== gen) {
        return;
      }
      this.setOriginUnreachable(503, Date.now());
      this.sql.exec("UPDATE wake_state SET active = 0, last_status = 503 WHERE id = 1");
    }
  }

  override async alarm(): Promise<void> {
    await this.probeOriginUntilAwake(Date.now());
  }

  private handleCacheGet(url: URL): Response {
    const key = url.searchParams.get("key") ?? "";
    if (!key) {
      return jsonResponse({ hit: false }, 200);
    }
    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT cache_key, cached_at_ms, payload_json, etag FROM snapshot_cache WHERE cache_key = ?",
        key,
      )
      .toArray();
    const row = rows[0] as unknown as SnapshotCacheRow | undefined;
    if (!row) {
      return jsonResponse({ hit: false }, 200);
    }
    return jsonResponse(
      {
        hit: true,
        cache_key: row.cache_key,
        cached_at_ms: Number(row.cached_at_ms),
        payload_json: String(row.payload_json),
        etag: String(row.etag),
      },
      200,
    );
  }

  private async handleCachePut(request: Request): Promise<Response> {
    const body = (await request.json()) as {
      key?: string;
      cached_at_ms?: number;
      payload_json?: string;
      etag?: string;
    };
    const key = typeof body.key === "string" ? body.key : "";
    const cachedAtMs =
      typeof body.cached_at_ms === "number" && Number.isFinite(body.cached_at_ms)
        ? body.cached_at_ms
        : Date.now();
    const payloadJson = typeof body.payload_json === "string" ? body.payload_json : "{}";
    const etag = typeof body.etag === "string" ? body.etag : "";

    if (!key) {
      return jsonResponse({ error: "missing_key" }, 400);
    }

    this.sql.exec(
      `INSERT INTO snapshot_cache (cache_key, cached_at_ms, payload_json, etag)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET
         cached_at_ms = excluded.cached_at_ms,
         payload_json = excluded.payload_json,
         etag = excluded.etag`,
      key,
      cachedAtMs,
      payloadJson,
      etag,
    );

    // Keep snapshot_cache bounded.
    this.sql.exec(
      `DELETE FROM snapshot_cache WHERE cache_key NOT IN (
        SELECT cache_key FROM snapshot_cache ORDER BY cached_at_ms DESC LIMIT ?
      )`,
      MAX_CACHE_ENTRIES,
    );

    return jsonResponse({ ok: true }, 200);
  }

  private handleCacheDelete(url: URL): Response {
    const key = url.searchParams.get("key") ?? "";
    if (!key || key === "*") {
      this.sql.exec("DELETE FROM snapshot_cache");
    } else {
      this.sql.exec("DELETE FROM snapshot_cache WHERE cache_key = ?", key);
    }
    return jsonResponse({ ok: true }, 200);
  }

  private handleFallbackStatus(): Response {
    const now = Date.now();
    const billing = this.getBillingState(now);
    const utcDate = currentUtcDate(now);
    const neonRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT utc_date, last_hit_ms, awake_ms FROM neon_awake_window WHERE utc_date = ?",
        utcDate,
      )
      .toArray();
    const neonRow = neonRows[0] as unknown as NeonAwakeRow | undefined;
    const neonAwakeMs = neonRow ? Number(neonRow.awake_ms) : 0;

    return jsonResponse(
      {
        billing_paused: billing.paused,
        last_status: billing.last_status,
        cooldown_until_ms: billing.cooldown_until_ms,
        reason: billing.reason,
        origin_unreachable: billing.unreachable,
        unreachable_until_ms: billing.unreachable_until_ms,
        neon_awake_ms: neonAwakeMs,
        neon_cap_ms: NEON_AWAKE_CAP_MS,
        neon_capped: neonAwakeMs >= NEON_AWAKE_CAP_MS,
      },
      200,
    );
  }

  private async handleBillingPause(request: Request): Promise<Response> {
    const body = (await request.json().catch(() => ({}))) as {
      status?: number;
      reason?: string;
    };
    const status = typeof body.status === "number" ? body.status : 403;
    const reason = typeof body.reason === "string" && body.reason ? body.reason : "billing-paused-403";
    this.setBillingPaused(status, reason, Date.now());
    return jsonResponse({ ok: true, paused: true, status, reason }, 200);
  }

  private handleNeonCheckAndRecord(): Response {
    const now = Date.now();
    const utcDate = currentUtcDate(now);
    this.sql.exec("DELETE FROM neon_awake_window WHERE utc_date < ?", utcDate);

    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT utc_date, last_hit_ms, awake_ms FROM neon_awake_window WHERE utc_date = ?",
        utcDate,
      )
      .toArray();
    const current = rows[0] as unknown as NeonAwakeRow | undefined;

    const currentAwake = current ? Number(current.awake_ms) : 0;
    const lastHitMs = current ? Number(current.last_hit_ms) : 0;

    if (currentAwake >= NEON_AWAKE_CAP_MS) {
      return jsonResponse(
        {
          allowed: false,
          awake_ms: currentAwake,
          cap_ms: NEON_AWAKE_CAP_MS,
          utc_date: utcDate,
        },
        200,
      );
    }

    const delta =
      lastHitMs > 0 ? Math.min(NEON_HIT_MAX_GAP_MS, Math.max(0, now - lastHitMs)) : 0;
    const nextAwake = currentAwake + delta;

    if (nextAwake >= NEON_AWAKE_CAP_MS) {
      this.sql.exec(
        `INSERT INTO neon_awake_window (utc_date, last_hit_ms, awake_ms)
         VALUES (?, ?, ?)
         ON CONFLICT(utc_date) DO UPDATE SET awake_ms = excluded.awake_ms`,
        utcDate,
        lastHitMs > 0 ? lastHitMs : now,
        nextAwake,
      );
      return jsonResponse(
        {
          allowed: false,
          awake_ms: nextAwake,
          cap_ms: NEON_AWAKE_CAP_MS,
          utc_date: utcDate,
        },
        200,
      );
    }

    this.sql.exec(
      `INSERT INTO neon_awake_window (utc_date, last_hit_ms, awake_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(utc_date) DO UPDATE SET
         last_hit_ms = excluded.last_hit_ms,
         awake_ms = excluded.awake_ms`,
      utcDate,
      now,
      nextAwake,
    );

    return jsonResponse(
      {
        allowed: true,
        awake_ms: nextAwake,
        cap_ms: NEON_AWAKE_CAP_MS,
        utc_date: utcDate,
      },
      200,
    );
  }

  private async handleReadLimit(request: Request): Promise<Response> {
    const body = (await request.json().catch(() => ({}))) as { ip?: string };
    const ip = typeof body.ip === "string" && body.ip.trim() ? body.ip.trim() : "127.0.0.1";
    const now = Date.now();

    this.sql.exec(
      "DELETE FROM read_rate_window WHERE window_start_ms < ?",
      now - READ_IP_WINDOW_MS,
    );

    const rows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT window_start_ms, count FROM read_rate_window WHERE ip = ?",
        ip,
      )
      .toArray();
    const current = rows[0] as unknown as RateWindowRow | undefined;

    if (!current || now - current.window_start_ms >= READ_IP_WINDOW_MS) {
      this.sql.exec(
        `INSERT INTO read_rate_window (ip, window_start_ms, count) VALUES (?, ?, 1)
         ON CONFLICT(ip) DO UPDATE SET window_start_ms = excluded.window_start_ms, count = 1`,
        ip,
        now,
      );
      return jsonResponse({ success: true, remaining: READ_IP_LIMIT - 1 }, 200);
    }

    if (current.count >= READ_IP_LIMIT) {
      return jsonResponse({ success: false, remaining: 0 }, 200);
    }

    this.sql.exec(
      "UPDATE read_rate_window SET count = ? WHERE ip = ?",
      current.count + 1,
      ip,
    );
    return jsonResponse({ success: true, remaining: READ_IP_LIMIT - (current.count + 1) }, 200);
  }

  private handleStatus(): Response {
    const now = Date.now();
    const utcDate = currentUtcDate(now);
    const rateRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT window_start_ms, count FROM rate_window WHERE id = 1",
      )
      .toArray();
    const wakeRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT last_wake_ms, active, last_status FROM wake_state WHERE id = 1",
      )
      .toArray();
    const dailyRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT utc_date, count FROM daily_quota WHERE utc_date = ?",
        utcDate,
      )
      .toArray();
    const neonRows = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT utc_date, last_hit_ms, awake_ms FROM neon_awake_window WHERE utc_date = ?",
        utcDate,
      )
      .toArray();
    return jsonResponse(
      {
        rate_window: rateRows[0] ?? null,
        wake_state: wakeRows[0] ?? null,
        billing_state: this.getBillingState(now),
        daily_quota: dailyRows[0] ?? null,
        neon_awake_window: neonRows[0] ?? null,
      },
      200,
    );
  }
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}
