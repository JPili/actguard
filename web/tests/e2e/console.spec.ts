import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { expect, test } from "@playwright/test";

const OUT_DIR = path.resolve(__dirname, "../../out");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
};

interface MockServerState {
  snapshotHits: number;
  healthzHits: number;
  originSleeping: boolean;
  healthzProbesWhileSleeping: number;
  actions: Array<Record<string, unknown>>;
  outbox_events: Array<Record<string, unknown>>;
  otel_spans: Array<Record<string, unknown>>;
  chaos_runs: Array<Record<string, unknown>>;
}

function createInitialState(): MockServerState {
  return {
    snapshotHits: 0,
    healthzHits: 0,
    originSleeping: false,
    healthzProbesWhileSleeping: 0,
    actions: [
      {
        id: "11111111-1111-1111-1111-111111111111",
        idempotency_key: "seed-pending-same-actor",
        tenant_id: "sandbox",
        action_type: "stripe.refund",
        target_resource: "ch_self_escalation",
        amount_cents: 4500,
        currency: "USD",
        state: "PENDING_APPROVAL",
        risk_tier: "WRITE_APPROVAL_REQUIRED",
        requester_id: "sandbox-approver",
        approver_id: null,
        attempt_count: 0,
        trace_id: "0123456789abcdef0123456789abcdef",
        created_at: "2026-12-17T00:10:00Z",
        updated_at: "2026-12-17T00:10:00Z",
      },
      {
        id: "22222222-2222-2222-2222-222222222222",
        idempotency_key: "seed-pending-operator",
        tenant_id: "sandbox",
        action_type: "orders.cancel",
        target_resource: "ord_approval_ok",
        amount_cents: 1900,
        currency: "USD",
        state: "PENDING_APPROVAL",
        risk_tier: "WRITE_APPROVAL_REQUIRED",
        requester_id: "sandbox-operator",
        approver_id: null,
        attempt_count: 0,
        trace_id: "0123456789abcdef0123456789abcdef",
        created_at: "2026-12-17T00:09:00Z",
        updated_at: "2026-12-17T00:09:00Z",
      },
      {
        id: "33333333-3333-3333-3333-333333333333",
        idempotency_key: "seed-quarantine-1",
        tenant_id: "sandbox",
        action_type: "stripe.refund",
        target_resource: "ch_crash_quarantine",
        amount_cents: 8200,
        currency: "USD",
        state: "NEEDS_RECONCILIATION",
        risk_tier: "WRITE_APPROVAL_REQUIRED",
        requester_id: "sandbox-operator",
        approver_id: "sandbox-approver",
        attempt_count: 1,
        trace_id: "0123456789abcdef0123456789abcdef",
        created_at: "2026-12-17T00:08:00Z",
        updated_at: "2026-12-17T00:08:30Z",
      },
    ],
    outbox_events: [
      {
        id: "101",
        aggregate_id: "33333333-3333-3333-3333-333333333333",
        topic: "actguard.actions",
        event_type: "action.needs_reconciliation",
        status: "PUBLISHED",
        attempts: 1,
        created_at: "2026-12-17T00:08:30Z",
      },
    ],
    otel_spans: [
      {
        seq_id: "9007199254740993",
        trace_id: "0123456789abcdef0123456789abcdef",
        span_id: "aaaa1111bbbb2222",
        parent_span_id: "",
        name: "api.submit_action",
        service_name: "actguard",
        status_code: "OK",
        attributes: {
          "http.request.header.x-origin-secret": "[REDACTED]",
          "http.request.header.authorization": "[REDACTED]",
          "actguard.target": "ch_crash_quarantine",
        },
        start_time_ns: "1734400000000000000",
        duration_ns: "2450000",
      },
      {
        seq_id: "9007199254740994",
        trace_id: "0123456789abcdef0123456789abcdef",
        span_id: "cccc3333dddd4444",
        parent_span_id: "aaaa1111bbbb2222",
        name: "store.reap_expired_lease",
        service_name: "actguard",
        status_code: "ERROR",
        attributes: {
          "lease.state": "NEEDS_RECONCILIATION",
        },
        start_time_ns: "1734400000001100000",
        duration_ns: "1150000",
      },
    ],
    chaos_runs: [],
  };
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(text) as Record<string, unknown>);
      } catch {
        resolve({});
      }
    });
  });
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  headers?: Record<string, string>,
): void {
  const raw = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'",
    "Cache-Control": "no-store",
    "X-Demo-Runtime": "live-origin",
    ...headers,
  });
  res.end(raw);
}

let server: http.Server;
let baseUrl: string;
let state: MockServerState;

test.beforeAll(async () => {
  state = createInitialState();

  server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = reqUrl.pathname;

    if (req.method === "GET" && pathname === "/api/snapshot") {
      state.snapshotHits += 1;
      const inFlight = state.actions.filter((a) => a.state === "IN_FLIGHT").length;
      const needsRecon = state.actions.filter(
        (a) => a.state === "NEEDS_RECONCILIATION",
      ).length;
      const completed = state.actions.filter((a) => a.state === "COMPLETED").length;
      const rejected = state.actions.filter((a) => a.state === "REJECTED").length;
      sendJson(
        res,
        200,
        {
          actions: state.actions,
          outbox_events: state.outbox_events,
          otel_spans: state.otel_spans,
          chaos_runs: state.chaos_runs,
          metrics: {
            total_actions: state.actions.length,
            in_flight: inFlight,
            needs_reconciliation: needsRecon,
            completed,
            rejected,
          },
          generated_at: "2026-12-17T00:12:00.000Z",
        },
        { "X-Edge-Cache": "HIT" },
      );
      return;
    }

    if (req.method === "GET" && pathname === "/healthz") {
      state.healthzHits += 1;
      if (state.originSleeping) {
        state.healthzProbesWhileSleeping += 1;
        if (state.healthzProbesWhileSleeping >= 2) {
          state.originSleeping = false;
          sendJson(res, 200, {
            status: "ok",
            pid: 4242,
            rss_bytes: 18_874_368,
            veriledger_connected: false,
            max_inflight_chaos: 2,
          });
          return;
        }
        sendJson(res, 202, { status: "warming_up", retry_after_ms: 200 });
        return;
      }
      sendJson(res, 200, {
        status: "ok",
        pid: 4242,
        rss_bytes: 18_874_368,
        veriledger_connected: false,
        max_inflight_chaos: 2,
      });
      return;
    }

    if (req.method === "POST" && pathname === "/api/chaos/run") {
      const role = String(req.headers["x-sandbox-role"] ?? "viewer");
      if (role !== "operator") {
        sendJson(res, 403, { error: "forbidden" });
        return;
      }
      if (state.originSleeping) {
        sendJson(res, 202, { status: "warming_up", retry_after_ms: 200 });
        return;
      }
      const body = await readJsonBody(req);
      const preset = String(body.preset ?? "concurrent_refund_hmac_rbac");
      const traceId = "fedcba9876543210fedcba9876543210";
      const runId = "99999999-9999-9999-9999-999999999999";

      const verdict = {
        passed: true,
        summary:
          "Concurrent idempotent refund, HMAC replay guard, and four-eyes RBAC verified",
        checks: [
          {
            name: "concurrent_idempotency_1_created",
            passed: true,
            expected: "1 created, 19 deduplicated",
            actual: "1 created, 19 deduplicated",
          },
          {
            name: "forged_stripe_hmac_rejected_401",
            passed: true,
            expected: "401",
            actual: "401",
          },
          {
            name: "expired_stripe_timestamp_rejected_401",
            passed: true,
            expected: "401",
            actual: "401",
          },
          {
            name: "four_eyes_same_actor_blocked",
            passed: true,
            expected: "ErrFourEyesViolation",
            actual: "four_eyes_violation",
          },
        ],
      };

      state.chaos_runs.unshift({
        id: runId,
        preset,
        trace_id: traceId,
        passed: true,
        verdict,
        duration_ms: 14,
        created_at: "2026-12-17T00:15:00Z",
      });

      state.otel_spans.unshift(
        {
          seq_id: "9007199254740999",
          trace_id: traceId,
          span_id: "1111aaaa2222bbbb",
          parent_span_id: "",
          name: `chaos.run.${preset}`,
          service_name: "actguard",
          status_code: "OK",
          attributes: {
            "chaos.preset": preset,
            "http.request.header.stripe-signature": "[REDACTED]",
            "http.request.header.x-origin-secret": "[REDACTED]",
          },
          start_time_ns: "1734400500000000000",
          duration_ns: "14000000",
        },
        {
          seq_id: "9007199254741000",
          trace_id: traceId,
          span_id: "3333cccc4444dddd",
          parent_span_id: "1111aaaa2222bbbb",
          name: "webhook.verify_hmac",
          service_name: "actguard",
          status_code: "ERROR",
          attributes: {
            "stripe-signature": "[REDACTED]",
            "hmac.reason": "invalid_signature",
          },
          start_time_ns: "1734400500002500000",
          duration_ns: "650000",
        },
      );

      sendJson(res, 200, {
        run_id: runId,
        preset,
        trace_id: traceId,
        duration_ms: 14,
        verdict,
      });
      return;
    }

    if (req.method === "GET" && pathname === "/api/traces") {
      const traceId = reqUrl.searchParams.get("trace_id") ?? "";
      const spans = state.otel_spans.filter((s) => s.trace_id === traceId);
      sendJson(res, 200, { trace_id: traceId, spans });
      return;
    }

    if (req.method === "POST" && pathname.startsWith("/api/actions/")) {
      const role = String(req.headers["x-sandbox-role"] ?? "viewer");
      const actorId = String(req.headers["x-actor-id"] ?? `sandbox-${role}`);
      const parts = pathname.split("/");
      const actionId = parts[3];
      const op = parts[4];
      const action = state.actions.find((a) => a.id === actionId);
      if (!action) {
        sendJson(res, 404, { error: "not_found" });
        return;
      }

      if (op === "approve") {
        if (role !== "approver") {
          sendJson(res, 403, { error: "forbidden" });
          return;
        }
        if (action.requester_id === actorId) {
          sendJson(res, 403, { error: "four_eyes_violation" });
          return;
        }
        action.state = "APPROVED";
        action.approver_id = actorId;
        sendJson(res, 200, { action });
        return;
      }

      if (op === "reconcile") {
        if (role !== "operator") {
          sendJson(res, 403, { error: "forbidden" });
          return;
        }
        const body = await readJsonBody(req);
        action.state =
          body.resolution === "COMMIT_EXTERNAL" ? "COMPLETED" : "ROLLED_BACK";
        sendJson(res, 200, { action });
        return;
      }
    }

    if (req.method === "POST" && pathname === "/api/sandbox/wasi-probe") {
      const role = String(req.headers["x-sandbox-role"] ?? "viewer");
      if (role !== "operator") {
        sendJson(res, 403, { error: "forbidden" });
        return;
      }
      const body = await readJsonBody(req);
      const probe = String(body.probe ?? "deny_host_fs");
      sendJson(
        res,
        200,
        probe === "deny_host_fs"
          ? {
              status: "blocked",
              escaped: false,
              exit_code: 77,
              fuel_used: 1200,
              runtime: "wazero",
            }
          : {
              status: "ok",
              escaped: false,
              exit_code: 0,
              fuel_used: 48200,
              runtime: "wazero",
            },
      );
      return;
    }

    if (req.method === "POST" && pathname === "/api/replay/temporal") {
      const role = String(req.headers["x-sandbox-role"] ?? "viewer");
      if (role !== "operator") {
        sendJson(res, 403, { error: "forbidden" });
        return;
      }
      const body = await readJsonBody(req);
      const inject = Boolean(body.inject_nondeterminism);
      sendJson(
        res,
        200,
        inject
          ? {
              replayed: false,
              nondeterministic_error: true,
              error: "NonDeterministicError: history mismatch",
              events_replayed: 11,
              sdk: "temporal-go-replayer",
            }
          : {
              replayed: true,
              nondeterministic_error: false,
              events_replayed: 11,
              sdk: "temporal-go-replayer",
            },
      );
      return;
    }

    // Static asset serving from web/out/ with edge CSP headers
    let relPath = pathname === "/" ? "/index.html" : pathname;
    let filePath = path.join(OUT_DIR, relPath);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      const htmlFallback = `${filePath}.html`;
      if (fs.existsSync(htmlFallback)) {
        filePath = htmlFallback;
      } else {
        filePath = path.join(OUT_DIR, "index.html");
      }
    }

    const ext = path.extname(filePath);
    const mime = MIME_TYPES[ext] ?? "application/octet-stream";
    const bytes = fs.readFileSync(filePath);
    res.writeHead(200, {
      "Content-Type": mime,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; connect-src 'self'",
    });
    res.end(bytes);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Failed to bind mock test server");
  }
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test.beforeEach(() => {
  state = createInitialState();
});

test("passive initial load calls /api/snapshot only (0 /healthz calls), renders ledger and BigInt W3C spans without errors", async ({
  page,
}) => {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.addInitScript(() => {
    window.addEventListener("securitypolicyviolation", (ev) => {
      (window as unknown as { __cspViolations?: string[] }).__cspViolations ??= [];
      (window as unknown as { __cspViolations: string[] }).__cspViolations.push(
        `${ev.violatedDirective}:${ev.blockedURI}`,
      );
    });
  });

  await page.goto(baseUrl, { waitUntil: "networkidle" });

  await expect(page.getByRole("heading", { name: /Deterministic Chaos Falsification/i })).toBeVisible();
  await expect(page.getByTestId("runtime-pill")).toContainText("LIVE ORIGIN");
  await expect(page.getByText("Snapshot: HIT")).toBeVisible();
  await expect(page.getByText("NEEDS_RECONCILIATION").first()).toBeVisible();

  // Cross-console suite navigation strip renders all 4 live suite links cleanly
  const suiteNav = page.getByRole("navigation", { name: /Distributed verification suite/i });
  await expect(suiteNav).toBeVisible();
  await expect(suiteNav.getByRole("link", { name: "ActGuard Console" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(suiteNav.getByRole("link", { name: "VeriLedger Explorer" })).toHaveAttribute(
    "href",
    "https://veriledger-edge.basespan.workers.dev",
  );
  await expect(suiteNav.getByRole("link", { name: "Chaos & Trace Bench" })).toHaveAttribute(
    "href",
    "https://actguard-infra-chaos-edge.basespan.workers.dev",
  );
  await expect(suiteNav.getByRole("link", { name: "TurnBench RTC" })).toHaveAttribute(
    "href",
    "https://turnbench-rtc.basespan.workers.dev",
  );

  // Passive load invariant: zero /healthz requests on initial load
  expect(state.snapshotHits).toBe(1);
  expect(state.healthzHits).toBe(0);

  // Verify 64-bit nanosecond span alignment and [REDACTED] attributes rendered in inspector
  await expect(page.getByText("1734400000000000000")).toBeVisible();
  await expect(page.getByText("[REDACTED]").first()).toBeVisible();

  const desktopOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
  );
  expect(desktopOverflow).toBe(false);
  const cspViolations = await page.evaluate(
    () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
  );
  expect(cspViolations).toEqual([]);
  expect(consoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test("mobile 390x844 layout renders with zero horizontal overflow, all 4 suite links, and zero console/CSP errors", async ({
  page,
}) => {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));
  await page.addInitScript(() => {
    window.addEventListener("securitypolicyviolation", (ev) => {
      (window as unknown as { __cspViolations?: string[] }).__cspViolations ??= [];
      (window as unknown as { __cspViolations: string[] }).__cspViolations.push(
        `${ev.violatedDirective}:${ev.blockedURI}`,
      );
    });
  });

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(baseUrl, { waitUntil: "networkidle" });

  await expect(page.getByRole("heading", { name: /Deterministic Chaos Falsification/i })).toBeVisible();
  await expect(page.getByTestId("runtime-pill")).toContainText("LIVE ORIGIN");
  const suiteNav = page.getByRole("navigation", { name: /Distributed verification suite/i });
  await expect(suiteNav.getByRole("link", { name: "TurnBench RTC" })).toHaveAttribute(
    "href",
    "https://turnbench-rtc.basespan.workers.dev",
  );

  const mobileOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
  );
  expect(mobileOverflow).toBe(false);
  const cspViolations = await page.evaluate(
    () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
  );
  expect(cspViolations).toEqual([]);
  expect(consoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test("role switching, four-eyes RBAC 403 violation, and keyboard navigation", async ({ page }) => {
  const unexpectedConsoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const text = msg.text();
      if (!text.includes("status of 403 (Forbidden)")) {
        unexpectedConsoleErrors.push(text);
      }
    }
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.goto(baseUrl, { waitUntil: "networkidle" });

  // Verify keyboard role switcher (operator -> approver via ArrowRight)
  const operatorRadio = page.getByRole("radio", { name: "operator" });
  await operatorRadio.focus();
  await page.keyboard.press("ArrowRight");
  const approverRadio = page.getByRole("radio", { name: "approver" });
  await expect(approverRadio).toHaveAttribute("aria-checked", "true");

  // Same-actor four-eyes violation (approver tries to approve action requested by sandbox-approver)
  const approveButtons = page.getByRole("button", { name: "Approve" });
  await approveButtons.first().click();
  await expect(
    page
      .getByRole("region", { name: /PostgreSQL State/i })
      .getByRole("alert"),
  ).toContainText("Four-eyes RBAC violation (403)");

  // Distinct approver succeeds on action requested by sandbox-operator
  await approveButtons.nth(1).click();
  await expect(page.getByText(/transitioned to APPROVED/i)).toBeVisible();

  // Switch to Outbox Events tab via keyboard ArrowRight
  const actionsTab = page.getByRole("tab", { name: /Actions & Leases/i });
  await actionsTab.focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: /Outbox Events/i })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page.getByText("action.needs_reconciliation")).toBeVisible();

  expect(unexpectedConsoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test("202 warm-up progress flow, 1-click chaos execution, Exogenous Oracle Matrix, and W3C Trace Waterfall", async ({
  page,
}) => {
  const unexpectedConsoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") unexpectedConsoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));

  // Put origin into sleeping mode BEFORE loading page; initial load still avoids /healthz
  state.originSleeping = true;
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  expect(state.healthzHits).toBe(0);

  // Trigger 1-click chaos preset -> 202 warm-up -> polls /healthz -> auto-completes chaos run
  await page
    .getByRole("button", { name: /20x Duplicate Refund \+ Forged HMAC \+ RBAC/i })
    .click();

  // Warm-up status strip becomes visible while polling, then completes with VERDICT PASS
  await expect(
    page.getByRole("progressbar", { name: /Origin warm-up progress/i }),
  ).toBeVisible();
  await expect(page.getByText("VERDICT PASS", { exact: true })).toBeVisible({
    timeout: 10_000,
  });
  expect(state.healthzHits).toBeGreaterThanOrEqual(2);

  // Exogenous Oracle assertions rendered
  await expect(page.getByText("concurrent_idempotency_1_created")).toBeVisible();
  await expect(page.getByText("1 created, 19 deduplicated").first()).toBeVisible();
  await expect(page.getByText("four_eyes_same_actor_blocked")).toBeVisible();

  // Trace Waterfall displays the newly executed chaos trace with BigInt nanosecond precision
  await expect(
    page.getByRole("option", { name: /chaos\.run\.concurrent_refund_hmac_rbac/i }),
  ).toBeVisible();
  await expect(page.getByText("1734400500000000000")).toBeVisible();

  // Copy quickstart snippet
  await page.getByRole("button", { name: "Copy npx @jpili/actguard init", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Copied command: npx @jpili/actguard init" })).toBeVisible();

  // VerificationLab: wazero WASI sandbox, Temporal WorkflowReplayer, TLA+ canonical vs buggy witness, and Go fuzz cards
  await page.getByRole("button", { name: "Probe Deny Host FS" }).click();
  await expect(page.getByTestId("wasi-sandbox-card")).toContainText("BLOCKED · wazero");
  await page.getByRole("button", { name: "Probe Fuel Cap" }).click();
  await expect(page.getByTestId("wasi-sandbox-card")).toContainText("OK · wazero");

  await page.getByRole("button", { name: "Run Temporal Replay" }).click();
  await expect(page.getByTestId("temporal-replay-card")).toContainText("REPLAY PASS");
  await page.getByLabel("Inject NonDeterministicError mutation").check();
  await page.getByRole("button", { name: "Run Temporal Replay" }).click();
  await expect(page.getByTestId("temporal-replay-card")).toContainText("NONDETERMINISTIC CAUGHT");

  await page.getByRole("button", { name: "ActGuard_Buggy.tla (Mutation)" }).click();
  await expect(page.getByTestId("tla-buggy-witness")).toContainText("InvFourEyesRBAC");
  await expect(page.getByTestId("fuzz-mcp")).toContainText("FuzzNormalizeToolName");
  await expect(page.getByTestId("fuzz-stripe")).toContainText("FuzzVerifySignature");
  await expect(page.getByTestId("fuzz-store")).toContainText("FuzzMemStoreTransitions");

  // Signed U4 Multi-Silicon Benchmarks panel
  const u4Panel = page.getByTestId("u4-benchmarks-panel");
  await expect(u4Panel).toBeVisible();
  await expect(u4Panel.getByText("1,900.68 RPS (38,094 reqs)")).toBeVisible();
  await u4Panel.getByRole("button", { name: "N2 /dev/kvm vs wazero" }).click();
  await expect(u4Panel.getByText(/243\.23 ms/)).toBeVisible();
  await expect(u4Panel.getByText(/0\.1612 ms/)).toBeVisible();
  await u4Panel.getByRole("button", { name: "Signed SHA-256 Manifest" }).click();
  await u4Panel.getByRole("button", { name: "Verify Static Manifest" }).click();
  await expect(u4Panel.getByText(/VERIFIED/)).toBeVisible();

  expect(unexpectedConsoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
});
