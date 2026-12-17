import { appendFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface ActionInputs {
  actguardUrl: string;
  bearerToken?: string;
  originSecret?: string;
  actionType: string;
  targetResource: string;
  idempotencyKey: string;
  amountCents: number;
  currency: string;
  payloadJson: string;
  requesterId: string;
  requireApproval: boolean;
  pollTimeoutSeconds: number;
  pollIntervalSeconds: number;
}

export interface ActionOutputs {
  action_id: string;
  state: string;
  deduplicated: string;
}

export interface ActionRunResult {
  passed: boolean;
  outputs: ActionOutputs;
  error?: string;
}

export interface ActionRuntime {
  env?: NodeJS.ProcessEnv;
  fetch?: typeof globalThis.fetch;
  sleep?: (ms: number) => Promise<void>;
  nowMs?: () => number;
  log?: (msg: string) => void;
  errorLog?: (msg: string) => void;
}

const FAILURE_STATES = new Set([
  "REJECTED",
  "BLOCKED",
  "FAILED",
  "NEEDS_RECONCILIATION",
  "ROLLED_BACK",
]);

const TERMINAL_SUCCESS_STATES = new Set(["COMPLETED"]);

function readInput(env: NodeJS.ProcessEnv, name: string, fallback = ""): string {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const value = env[key];
  return value !== undefined ? value.trim() : fallback;
}

function parseBool(value: string, defaultVal: boolean): boolean {
  if (!value) return defaultVal;
  return value.toLowerCase() === "true" || value === "1";
}

function parseNonNegInt(value: string, defaultVal: number): number {
  if (!value) return defaultVal;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid non-negative integer input: "${value}"`);
  }
  return n;
}

export function loadActionInputs(env: NodeJS.ProcessEnv = process.env): ActionInputs {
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
    bearerToken: readInput(env, "bearer_token") || undefined,
    originSecret: readInput(env, "origin_secret") || undefined,
    actionType,
    targetResource,
    idempotencyKey,
    amountCents: parseNonNegInt(readInput(env, "amount_cents", "0"), 0),
    currency: readInput(env, "currency", "USD") || "USD",
    payloadJson,
    requesterId: readInput(env, "requester_id", "github-action") || "github-action",
    requireApproval: parseBool(readInput(env, "require_approval", "true"), true),
    pollTimeoutSeconds: parseNonNegInt(readInput(env, "poll_timeout_seconds", "300"), 300),
    pollIntervalSeconds: Math.max(1, parseNonNegInt(readInput(env, "poll_interval_seconds", "3"), 3)),
  };
}

function normalizeState(raw: unknown): string {
  if (typeof raw !== "string") return "UNKNOWN";
  return raw.replace(/^ACTION_STATE_/, "").toUpperCase();
}

async function writeGithubOutputs(
  outputs: ActionOutputs,
  githubOutputPath?: string,
): Promise<void> {
  if (!githubOutputPath) return;
  const lines = [
    `action_id=${outputs.action_id}`,
    `state=${outputs.state}`,
    `deduplicated=${outputs.deduplicated}`,
  ].join("\n") + "\n";
  await appendFile(githubOutputPath, lines, "utf8");
}

export async function runAction(runtime: ActionRuntime = {}): Promise<ActionRunResult> {
  const env = runtime.env ?? process.env;
  const fetchImpl = runtime.fetch ?? globalThis.fetch;
  const sleep = runtime.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const nowMs = runtime.nowMs ?? (() => Date.now());
  const log = runtime.log ?? ((msg: string) => process.stdout.write(`${msg}\n`));
  const errorLog = runtime.errorLog ?? ((msg: string) => process.stdout.write(`::error::${msg}\n`));

  const inputs = loadActionInputs(env);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (inputs.bearerToken) {
    headers["Authorization"] = `Bearer ${inputs.bearerToken}`;
  }
  if (inputs.originSecret) {
    headers["X-Origin-Secret"] = inputs.originSecret;
  }

  const deadlineMs = nowMs() + inputs.pollTimeoutSeconds * 1000;

  let actionId = "";
  let state = "UNKNOWN";
  let deduplicated = false;

  // Submit action (retrying 202 warming_up responses within deadline)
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
        requester_id: inputs.requesterId,
      }),
    });

    if (submitResp.status === 202) {
      const body = (await submitResp.json().catch(() => ({}))) as { retry_after_ms?: number };
      const waitMs = Math.max(250, body.retry_after_ms ?? 3000);
      if (nowMs() + waitMs > deadlineMs) {
        const outputs = { action_id: "", state: "TIMEOUT", deduplicated: "false" };
        await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);
        const msg = "ActGuard origin warm-up exceeded poll_timeout_seconds";
        errorLog(msg);
        return { passed: false, outputs, error: msg };
      }
      log(`ActGuard warming up, retrying in ${waitMs}ms`);
      await sleep(waitMs);
      continue;
    }

    const submitText = await submitResp.text();
    const submitData = submitText ? (JSON.parse(submitText) as {
      deduplicated?: boolean;
      error?: string;
      action?: { id?: string; state?: string };
    }) : {};

    if (!submitResp.ok) {
      const errState = submitResp.status === 403 ? "BLOCKED" : "FAILED";
      const outputs = {
        action_id: submitData.action?.id ?? "",
        state: errState,
        deduplicated: "false",
      };
      await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);
      const msg = `SubmitAction failed (${submitResp.status}): ${submitData.error ?? submitText}`;
      errorLog(msg);
      return { passed: false, outputs, error: msg };
    }

    actionId = submitData.action?.id ?? "";
    state = normalizeState(submitData.action?.state);
    deduplicated = Boolean(submitData.deduplicated);
    break;
  }

  log(`Action submitted: id=${actionId} state=${state} deduplicated=${deduplicated}`);

  while (!TERMINAL_SUCCESS_STATES.has(state) && !FAILURE_STATES.has(state)) {
    if (nowMs() >= deadlineMs) {
      const outputs = {
        action_id: actionId,
        state,
        deduplicated: String(deduplicated),
      };
      await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);
      const msg = `Timed out waiting for action ${actionId} (last state: ${state})`;
      errorLog(msg);
      return { passed: false, outputs, error: msg };
    }

    await sleep(inputs.pollIntervalSeconds * 1000);

    const pollResp = await fetchImpl(
      `${inputs.actguardUrl}/api/actions/${encodeURIComponent(actionId)}`,
      { method: "GET", headers },
    );

    if (pollResp.status === 202) {
      continue;
    }

    if (!pollResp.ok) {
      const errText = await pollResp.text();
      const outputs = {
        action_id: actionId,
        state: "FAILED",
        deduplicated: String(deduplicated),
      };
      await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);
      const msg = `Poll failed (${pollResp.status}): ${errText}`;
      errorLog(msg);
      return { passed: false, outputs, error: msg };
    }

    const pollData = (await pollResp.json()) as { action?: { state?: string } };
    state = normalizeState(pollData.action?.state);
    log(`Polled action ${actionId}: state=${state}`);
  }

  const outputs: ActionOutputs = {
    action_id: actionId,
    state,
    deduplicated: String(deduplicated),
  };
  await writeGithubOutputs(outputs, env.GITHUB_OUTPUT);

  if (FAILURE_STATES.has(state)) {
    const msg = `Action ${actionId} terminated in failure state: ${state}`;
    errorLog(msg);
    return { passed: false, outputs, error: msg };
  }

  return { passed: true, outputs };
}

function isDirectExecution(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  runAction()
    .then((res) => {
      if (!res.passed) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      process.stdout.write(`::error::${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
