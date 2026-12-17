import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = (__ENV.BASE_URL || "http://127.0.0.1:8080").replace(/\/+$/, "");
const ORIGIN_SECRET = __ENV.ORIGIN_SECRET || "";
const VUS = Number(__ENV.K6_VUS || "5");
const DURATION = __ENV.K6_DURATION || "20s";
const RUN_CHAOS = (__ENV.K6_RUN_CHAOS || "true") === "true";

export const options = {
  scenarios: {
    snapshot_and_idempotency: {
      executor: "constant-vus",
      vus: VUS,
      duration: DURATION,
      exec: "exerciseControlPlane",
    },
    ...(RUN_CHAOS
      ? {
          chaos_burst: {
            executor: "per-vu-iterations",
            vus: 2,
            iterations: 3,
            exec: "exerciseChaos",
            startTime: "2s",
          },
        }
      : {}),
  },
  thresholds: {
    http_req_failed: ["rate<0.05"],
    "http_req_duration{endpoint:snapshot}": ["p(95)<500"],
  },
};

function commonHeaders(role) {
  const headers = {
    "Content-Type": "application/json",
    "Sec-Fetch-Site": "same-origin",
    "X-Sandbox-Role": role,
  };
  if (ORIGIN_SECRET) {
    headers["X-Origin-Secret"] = ORIGIN_SECRET;
  }
  return headers;
}

export function exerciseControlPlane() {
  // 1. Read snapshot (edge-cached or origin PostgreSQL snapshot)
  const snapRes = http.get(`${BASE_URL}/api/snapshot`, {
    headers: ORIGIN_SECRET ? { "X-Origin-Secret": ORIGIN_SECRET } : {},
    tags: { endpoint: "snapshot" },
  });
  check(snapRes, {
    "snapshot status 200": (r) => r.status === 200,
    "snapshot has metrics": (r) => {
      try {
        const body = r.json();
        return body && typeof body.metrics === "object";
      } catch (_) {
        return false;
      }
    },
  });

  // 2. Idempotent POST /api/actions burst (shared key + per-iteration key)
  const sharedPayload = JSON.stringify({
    idempotency_key: "k6-shared-refund-key",
    tenant_id: "bench",
    action_type: "stripe.refund",
    target_resource: "ch_k6_shared",
    amount_cents: 1500,
    currency: "USD",
    require_approval: true,
    risk_tier: "WRITE_APPROVAL_REQUIRED",
    payload: { charge_id: "ch_k6_shared", amount_cents: 1500 },
  });

  const sharedRes = http.post(`${BASE_URL}/api/actions`, sharedPayload, {
    headers: commonHeaders("operator"),
    tags: { endpoint: "submit_shared" },
  });
  check(sharedRes, {
    "shared submit accepted or bounded": (r) =>
      r.status === 200 || r.status === 201 || r.status === 202 || r.status === 429,
  });

  const uniqueKey = `k6-vu-${__VU}-iter-${__ITER}`;
  const uniquePayload = JSON.stringify({
    idempotency_key: uniqueKey,
    tenant_id: "bench",
    action_type: "orders.lookup",
    target_resource: `ord_${__VU}_${__ITER}`,
    amount_cents: 0,
    currency: "USD",
    require_approval: false,
    risk_tier: "READ_AUTO",
    payload: { order_id: `ord_${__VU}_${__ITER}` },
  });

  const uniqueRes = http.post(`${BASE_URL}/api/actions`, uniquePayload, {
    headers: commonHeaders("operator"),
    tags: { endpoint: "submit_unique" },
  });
  check(uniqueRes, {
    "unique submit accepted or bounded": (r) =>
      r.status === 200 || r.status === 201 || r.status === 202 || r.status === 429,
  });

  sleep(0.5);
}

export function exerciseChaos() {
  const payload = JSON.stringify({
    preset: "concurrent_refund_hmac_rbac",
    concurrency: 20,
  });

  const res = http.post(`${BASE_URL}/api/chaos/run`, payload, {
    headers: commonHeaders("operator"),
    tags: { endpoint: "chaos_run" },
  });

  check(res, {
    "chaos run 200, 202 warming_up, or 429 bounded": (r) =>
      r.status === 200 || r.status === 202 || r.status === 429,
    "chaos verdict passes when 200": (r) => {
      if (r.status !== 200) return true;
      try {
        const body = r.json();
        return Boolean(body && body.verdict && body.verdict.passed === true);
      } catch (_) {
        return false;
      }
    },
  });

  sleep(1);
}
