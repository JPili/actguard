import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { startNeonLocalProxy } from "./neon-local-proxy.js";

function makeNeonResponseForQuery(query: string) {
  const q = query.toLowerCase();
  if (q.includes("from actions") && q.includes("count(*)")) {
    return {
      fields: [
        { name: "total_actions", dataTypeID: 23 },
        { name: "in_flight", dataTypeID: 23 },
        { name: "needs_reconciliation", dataTypeID: 23 },
        { name: "completed", dataTypeID: 23 },
        { name: "rejected", dataTypeID: 23 },
      ],
      rows: [["3", "1", "0", "2", "0"]],
    };
  }
  if (q.includes("from actions")) {
    return {
      fields: [
        { name: "id", dataTypeID: 25 },
        { name: "idempotency_key", dataTypeID: 25 },
        { name: "tenant_id", dataTypeID: 25 },
        { name: "action_type", dataTypeID: 25 },
        { name: "target_resource", dataTypeID: 25 },
        { name: "amount_cents", dataTypeID: 20 },
        { name: "currency", dataTypeID: 25 },
        { name: "state", dataTypeID: 25 },
        { name: "risk_tier", dataTypeID: 25 },
        { name: "requester_id", dataTypeID: 25 },
        { name: "approver_id", dataTypeID: 25 },
        { name: "attempt_count", dataTypeID: 23 },
        { name: "external_ref_id", dataTypeID: 25 },
        { name: "trace_id", dataTypeID: 25 },
        { name: "created_at", dataTypeID: 1184 },
        { name: "updated_at", dataTypeID: 1184 },
      ],
      rows: [
        [
          "11111111-1111-1111-1111-111111111111",
          "idem-edge-1",
          "sandbox",
          "stripe.refund",
          "ch_1",
          "5000",
          "USD",
          "COMPLETED",
          "WRITE_APPROVAL_REQUIRED",
          "op-1",
          "ap-1",
          "1",
          "re_1",
          "tr-1",
          "2026-12-17T00:00:00Z",
          "2026-12-17T00:00:01Z",
        ],
      ],
    };
  }
  if (q.includes("from otel_spans")) {
    return {
      fields: [
        { name: "seq_id", dataTypeID: 25 },
        { name: "trace_id", dataTypeID: 25 },
        { name: "span_id", dataTypeID: 25 },
        { name: "parent_span_id", dataTypeID: 25 },
        { name: "name", dataTypeID: 25 },
        { name: "service_name", dataTypeID: 25 },
        { name: "status_code", dataTypeID: 25 },
        { name: "attributes", dataTypeID: 3802 },
        { name: "start_time_ns", dataTypeID: 25 },
        { name: "duration_ns", dataTypeID: 25 },
        { name: "created_at", dataTypeID: 1184 },
      ],
      rows: [
        [
          "9007199254740993",
          "tr-1",
          "sp-1",
          "",
          "actguard.submit",
          "actguard",
          "OK",
          "{}",
          "1734400000000000000",
          "1200000",
          "2026-12-17T00:00:00Z",
        ],
      ],
    };
  }
  return { fields: [], rows: [] };
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function writeJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    ...extraHeaders,
  });
  res.end(data);
}

export default async function setup() {
  let neonHits = 0;
  let originHits = 0;
  let originMode: "awake" | "sleeping" | "slow" = "awake";
  let lastOriginSecret = "";
  let lastStripeSignature = "";
  let aivenState: "RUNNING" | "POWEROFF" = "RUNNING";
  let aivenPutPowered = 0;

  const neonProxy = await startNeonLocalProxy({
    host: "127.0.0.1",
    port: 19842,
    queryHandler: (query) => {
      neonHits++;
      return makeNeonResponseForQuery(query);
    },
  });

  const originServer = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1:19841");

    if (url.pathname === "/__control/reset") {
      neonHits = 0;
      originHits = 0;
      originMode = "awake";
      lastOriginSecret = "";
      lastStripeSignature = "";
      aivenState = "RUNNING";
      aivenPutPowered = 0;
      writeJson(res, 200, { ok: true });
      return;
    }

    if (url.pathname === "/__control/mode") {
      const m = url.searchParams.get("mode");
      originMode = m === "sleeping" ? "sleeping" : m === "slow" ? "slow" : "awake";
      writeJson(res, 200, { originMode });
      return;
    }

    if (url.pathname === "/__control/aiven") {
      aivenState = url.searchParams.get("state") === "POWEROFF" ? "POWEROFF" : "RUNNING";
      writeJson(res, 200, { aivenState });
      return;
    }

    if (url.pathname === "/__control/stats") {
      writeJson(res, 200, {
        neonHits,
        originHits,
        originMode,
        lastOriginSecret,
        lastStripeSignature,
        aivenState,
        aivenPutPowered,
      });
      return;
    }

    // Mock Aiven REST API v1 endpoints (does not increment Render originHits)
    if (url.pathname.startsWith("/__aiven/v1/project/")) {
      const rawBody = await readBody(req);
      if (req.method === "GET") {
        writeJson(res, 200, {
          service: {
            state: aivenState,
            powered: aivenState !== "POWEROFF",
            service_uri: "kafka-test.aivencloud.com:21845",
            components: [
              {
                component: "kafka",
                host: "kafka-test.aivencloud.com",
                port: 21845,
                usage: "primary",
                kafka_authentication_method: "certificate",
                tls: true,
              },
            ],
          },
        });
        return;
      }
      if (req.method === "PUT") {
        const parsed = rawBody ? (JSON.parse(rawBody) as { powered?: boolean }) : {};
        if (parsed.powered === true) {
          aivenPutPowered++;
          aivenState = "RUNNING";
        }
        writeJson(res, 200, { service: { state: aivenState, powered: true } });
        return;
      }
    }

    originHits++;
    lastOriginSecret = String(req.headers["x-origin-secret"] ?? "");
    lastStripeSignature = String(req.headers["stripe-signature"] ?? "");

    await readBody(req);

    if (originMode === "slow") {
      await new Promise((resolve) => setTimeout(resolve, 3_200));
    }

    if (originMode === "sleeping") {
      writeJson(res, 503, { error: "origin_sleeping" });
      return;
    }

    if (url.pathname === "/readyz") {
      writeJson(
        res,
        200,
        { ready: true, status: "ok", pid: 1 },
        { Server: "internal-go", "X-Powered-By": "leak", "Set-Cookie": "sid=secret" },
      );
      return;
    }

    if (url.pathname === "/api/chaos/run") {
      writeJson(
        res,
        200,
        { run_id: "r1", verdict: { passed: true } },
        { Server: "internal-go", "X-Powered-By": "leak", "Set-Cookie": "sid=secret" },
      );
      return;
    }

    if (url.pathname === "/api/webhooks/stripe") {
      writeJson(res, 200, { disposition: "ACCEPTED" });
      return;
    }

    if (url.pathname.startsWith("/actguard.v1.ActGuardService/")) {
      writeJson(res, 200, { actions: [] });
      return;
    }

    if (url.pathname.startsWith("/api/actions")) {
      writeJson(res, 200, { action: { id: "act-1", state: "COMPLETED" } });
      return;
    }

    if (url.pathname === "/api/traces") {
      writeJson(res, 200, { trace_id: url.searchParams.get("trace_id") ?? "", spans: [] });
      return;
    }

    writeJson(res, 404, { error: "not_found" });
  });

  await new Promise<void>((resolve, reject) => {
    originServer.once("error", reject);
    originServer.listen(19841, "127.0.0.1", () => resolve());
  });

  return async () => {
    await new Promise<void>((resolve) => originServer.close(() => resolve()));
    await neonProxy.close();
  };
}
