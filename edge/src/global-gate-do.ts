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
  ASSETS: Fetcher;
  RL_IP: RateLimit;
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
const WAKE_COOLDOWN_MS = 15_000;
const WAKE_ACTIVE_TTL_MS = 60_000;
const DEFAULT_WAKE_MAX_MS = 45_000;
const DEFAULT_WAKE_POLL_INTERVAL_MS = 3_000;

interface RateWindowRow {
  window_start_ms: number;
  count: number;
}

interface WakeStateRow {
  last_wake_ms: number;
  active: number;
  last_status: number;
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

  constructor(ctx: DurableObjectState, env: EdgeEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;

    ctx.blockConcurrencyWhile(async () => {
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
    });
  }

  override async fetch(request: Request): Promise<Response> {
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

    return jsonResponse({ error: "not_found" }, 404);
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
      return jsonResponse({
        allowed: true,
        remaining: GLOBAL_LIMIT - 1,
        limit: GLOBAL_LIMIT,
      }, 200);
    }

    if (current.count >= GLOBAL_LIMIT) {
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
    }

    const nextCount = current.count + 1;
    this.sql.exec("UPDATE rate_window SET count = ? WHERE id = 1", nextCount);
    return jsonResponse({
      allowed: true,
      remaining: GLOBAL_LIMIT - nextCount,
      limit: GLOBAL_LIMIT,
    }, 200);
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

    this.sql.exec(
      `INSERT INTO wake_state (id, last_wake_ms, active, last_status)
       VALUES (1, ?, 1, 202)
       ON CONFLICT(id) DO UPDATE SET last_wake_ms = excluded.last_wake_ms, active = 1, last_status = 202`,
      now,
    );

    this.ctx.waitUntil(this.probeOriginUntilAwake(now));

    return jsonResponse(
      {
        status: "warming_up",
        single_flight: true,
        started: true,
      },
      202,
    );
  }

  private async probeOriginUntilAwake(startedAtMs: number): Promise<void> {
    const maxMs = parsePositiveInt(this.env.WAKE_MAX_MS, DEFAULT_WAKE_MAX_MS);
    const pollMs = parsePositiveInt(
      this.env.WAKE_POLL_INTERVAL_MS,
      DEFAULT_WAKE_POLL_INTERVAL_MS,
    );

    try {
      if (
        !this.env.ORIGIN_URL ||
        (this.env.ALLOW_LOOPBACK_ORIGIN !== "true" && isLoopbackUrl(this.env.ORIGIN_URL))
      ) {
        this.sql.exec("UPDATE wake_state SET active = 0, last_status = 503 WHERE id = 1");
        return;
      }

      const target = `${this.env.ORIGIN_URL.replace(/\/+$/, "")}/healthz`;
      const probeHeaders: Record<string, string> = {};
      if (this.env.ORIGIN_SECRET) {
        probeHeaders["X-Origin-Secret"] = this.env.ORIGIN_SECRET;
      }

      while (true) {
        let status = 503;
        try {
          const resp = await fetch(target, {
            method: "GET",
            headers: probeHeaders,
            signal: AbortSignal.timeout(2_000),
          });
          status = resp.status;
          await resp.body?.cancel().catch(() => {});
          if (resp.ok) {
            this.sql.exec(
              "UPDATE wake_state SET active = 0, last_status = ? WHERE id = 1",
              status,
            );
            return;
          }
        } catch {
          status = 503;
        }

        const elapsed = Date.now() - startedAtMs;
        if (elapsed >= maxMs) {
          this.sql.exec(
            "UPDATE wake_state SET active = 0, last_status = ? WHERE id = 1",
            status,
          );
          return;
        }

        await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, maxMs - elapsed)));
      }
    } catch {
      this.sql.exec("UPDATE wake_state SET active = 0, last_status = 503 WHERE id = 1");
    }
  }

  override async alarm(): Promise<void> {
    await this.probeOriginUntilAwake(Date.now());
  }

  private handleStatus(): Response {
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
    return jsonResponse(
      {
        rate_window: rateRows[0] ?? null,
        wake_state: wakeRows[0] ?? null,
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
