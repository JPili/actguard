// src/index.ts
import { appendFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
var FAILURE_STATES = /* @__PURE__ */ new Set([
  "REJECTED",
  "BLOCKED",
  "FAILED",
  "NEEDS_RECONCILIATION",
  "ROLLED_BACK"
]);
var TERMINAL_SUCCESS_STATES = /* @__PURE__ */ new Set(["COMPLETED"]);
function readInput(env, name, fallback = "") {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const value = env[key];
  return value !== void 0 ? value.trim() : fallback;
}
function parseBool(value, defaultVal) {
  if (!value) return defaultVal;
  return value.toLowerCase() === "true" || value === "1";
}
function parseNonNegInt(value, defaultVal) {
  if (!value) return defaultVal;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid non-negative integer input: "${value}"`);
  }
  return n;
}
function loadActionInputs(env = process.env) {
  const actguardUrl = readInput(env, "actguard_url").replace(/\/+$/, "");
  const actionType = readInput(env, "action_type");
  const targetResource = readInput(env, "target_resource");
  const idempotencyKey = readInput(env, "idempotency_key");
  if (!actguardUrl) throw new Error("Missing required input: actguard_url");
  if (!actionType) throw new Error("Missing required input: action_type");
  if (!targetResource) throw new Error("Missing required input: target_resource");
  if (!idempotencyKey) throw new Error("Missing required input: idempotency_key");
  const payloadJson = readInput(env, "payload_json", "{}") || "{}";
  JSON.parse(payloadJson);
  return {
    actguardUrl,
    bearerToken: readInput(env, "bearer_token") || void 0,
    originSecret: readInput(env, "origin_secret") || void 0,
    actionType,
    targetResource,
    idempotencyKey,
    amountCents: parseNonNegInt(readInput(env, "amount_cents", "0"), 0),
    currency: readInput(env, "currency", "USD") || "USD",
    payloadJson,
    requesterId: readInput(env, "requester_id", "github-action") || "github-action",
    requireApproval: parseBool(readInput(env, "require_approval", "true"), true),
    pollTimeoutSeconds: parseNonNegInt(readInput(env, "poll_timeout_seconds", "300"), 300),
    pollIntervalSeconds: Math.max(1, parseNonNegInt(readInput(env, "poll_interval_seconds", "3"), 3))
  };
}
function normalizeState(raw) {
  if (typeof raw !== "string") return "UNKNOWN";
  return raw.replace(/^ACTION_STATE_/, "").toUpperCase();
}
async function writeGithubOutputs(outputs, githubOutputPath) {
  if (!githubOutputPath) return;
  const lines = [
    `action_id=${outputs.action_id}`,
    `state=${outputs.state}`,
    `deduplicated=${outputs.deduplicated}`
  ].join("\n") + "\n";
  await appendFile(githubOutputPath, lines, "utf8");
}
async function runAction(runtime = {}) {
  const env = runtime.env ?? process.env;
  const fetchImpl = runtime.fetch ?? globalThis.fetch;
  const sleep = runtime.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const nowMs = runtime.nowMs ?? (() => Date.now());
  const log = runtime.log ?? ((msg) => process.stdout.write(`${msg}
`));
  const errorLog = runtime.errorLog ?? ((msg) => process.stdout.write(`::error::${msg}
`));
  const inputs = loadActionInputs(env);
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json"
  };
  if (inputs.bearerToken) {
    headers["Authorization"] = `Bearer ${inputs.bearerToken}`;
  }
  if (inputs.originSecret) {
    headers["X-Origin-Secret"] = inputs.originSecret;
  }
  const deadlineMs = nowMs() + inputs.pollTimeoutSeconds * 1e3;
  let actionId = "";
  let state = "UNKNOWN";
  let deduplicated = false;
  while (true) {
    const submitResp = await fetchImpl(`${inputs.actguardUrl}/api/actions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        idempotency_key: inputs.idempotencyKey,
        action_type: inputs.actionType,
        target_resource: inputs.targetResource,
        amount_cents: inputs.amountCents,
        currency: inputs.currency,
        payload_json: inputs.payloadJson,
        require_approval: inputs.requireApproval,
        requester_id: inputs.requesterId
      })
    });
    if (submitResp.status === 202) {
      const body = await submitResp.json().catch(() => ({}));
      const waitMs = Math.max(250, body.retry_after_ms ?? 3e3);
      if (nowMs() + waitMs > deadlineMs) {
        const outputs2 = { action_id: "", state: "TIMEOUT", deduplicated: "false" };
        await writeGithubOutputs(outputs2, env.GITHUB_OUTPUT);
        const msg = "ActGuard origin warm-up exceeded poll_timeout_seconds";
        errorLog(msg);
        return { passed: false, outputs: outputs2, error: msg };
      }
      log(`ActGuard warming up, retrying in ${waitMs}ms`);
      await sleep(waitMs);
      continue;
    }
    const submitText = await submitResp.text();
    const submitData = submitText ? JSON.parse(submitText) : {};
    if (!submitResp.ok) {
      const errState = submitResp.status === 403 ? "BLOCKED" : "FAILED";
      const outputs2 = {
        action_id: submitData.action?.id ?? "",
        state: errState,
        deduplicated: "false"
      };
      await writeGithubOutputs(outputs2, env.GITHUB_OUTPUT);
      const msg = `SubmitAction failed (${submitResp.status}): ${submitData.error ?? submitText}`;
      errorLog(msg);
      return { passed: false, outputs: outputs2, error: msg };
    }
    actionId = submitData.action?.id ?? "";
    state = normalizeState(submitData.action?.state);
    deduplicated = Boolean(submitData.deduplicated);
    break;
  }
  log(`Action submitted: id=${actionId} state=${state} deduplicated=${deduplicated}`);
  while (!TERMINAL_SUCCESS_STATES.has(state) && !FAILURE_STATES.has(state)) {
    if (nowMs() >= deadlineMs) {
      const outputs2 = {
        action_id: actionId,
        state,
        deduplicated: String(deduplicated)
      };
      await writeGithubOutputs(outputs2, env.GITHUB_OUTPUT);
      const msg = `Timed out waiting for action ${actionId} (last state: ${state})`;
      errorLog(msg);
      return { passed: false, outputs: outputs2, error: msg };
    }
    await sleep(inputs.pollIntervalSeconds * 1e3);
    const pollResp = await fetchImpl(
      `${inputs.actguardUrl}/api/actions/${encodeURIComponent(actionId)}`,
      { method: "GET", headers }
    );
    if (pollResp.status === 202) {
      continue;
    }
    if (!pollResp.ok) {
      const errText = await pollResp.text();
      const outputs2 = {
        action_id: actionId,
        state: "FAILED",
        deduplicated: String(deduplicated)
      };
      await writeGithubOutputs(outputs2, env.GITHUB_OUTPUT);
      const msg = `Poll failed (${pollResp.status}): ${errText}`;
      errorLog(msg);
      return { passed: false, outputs: outputs2, error: msg };
    }
    const pollData = await pollResp.json();
    state = normalizeState(pollData.action?.state);
    log(`Polled action ${actionId}: state=${state}`);
  }
  const outputs = {
    action_id: actionId,
    state,
    deduplicated: String(deduplicated)
  };
  await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);
  if (FAILURE_STATES.has(state)) {
    const msg = `Action ${actionId} terminated in failure state: ${state}`;
    errorLog(msg);
    return { passed: false, outputs, error: msg };
  }
  return { passed: true, outputs };
}
function isDirectExecution() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}
if (isDirectExecution()) {
  runAction().then((res) => {
    if (!res.passed) {
      process.exitCode = 1;
    }
  }).catch((err) => {
    process.stdout.write(`::error::${err instanceof Error ? err.message : String(err)}
`);
    process.exitCode = 1;
  });
}
export {
  loadActionInputs,
  runAction
};
