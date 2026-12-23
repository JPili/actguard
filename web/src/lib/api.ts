import type {
  ActionRecord,
  ChaosPreset,
  ChaosRunResult,
  DemoRuntimeMode,
  EdgeCacheStatus,
  HealthResponse,
  OracleVerdict,
  OtelSpanRecord,
  SandboxRole,
  SnapshotPayload,
  TemporalReplayResponse,
  WarmupProgressState,
  WasiProbeKind,
  WasiProbeResponse,
} from "./types";

export class ApiRequestError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function actorIdForRole(role: SandboxRole): string {
  return `sandbox-${role}`;
}

export function parseVerdict(raw: OracleVerdict | string | null | undefined): OracleVerdict | null {
  if (!raw) return null;
  if (typeof raw === "string") {
    try {
      return JSON.parse(raw) as OracleVerdict;
    } catch {
      return null;
    }
  }
  return raw;
}

function buildHeaders(role: SandboxRole, extra?: Record<string, string>): Headers {
  const headers = new Headers(extra);
  headers.set("Accept", "application/json");
  headers.set("X-Sandbox-Role", role);
  headers.set("X-Actor-Id", actorIdForRole(role));
  return headers;
}

async function parseBodySafe(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function extractErrorCode(status: number, parsed: unknown): string {
  if (typeof parsed === "object" && parsed !== null && "error" in parsed) {
    return String((parsed as { error: unknown }).error);
  }
  return `http_${status}`;
}

function formatErrorMessage(status: number, code: string): string {
  if (status === 403 && code === "four_eyes_violation") {
    return "Four-eyes RBAC violation (403): approver_id must differ from requester_id.";
  }
  if (status === 403 && code === "forbidden") {
    return "Role restricted (403): active sandbox role does not permit this operation.";
  }
  if (status === 429) {
    return "Rate limit reached (429): edge or chaos concurrency gate throttled the request.";
  }
  if (status === 409) {
    return `State conflict (409): ${code}.`;
  }
  return `Request failed (${status}): ${code}`;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Warm-up polling cancelled", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Warm-up polling cancelled", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function parseDemoRuntime(raw: string | null): DemoRuntimeMode | null {
  const norm = (raw ?? "").trim().toLowerCase();
  if (
    norm === "live-origin" ||
    norm === "edge-fallback" ||
    norm === "warming-up" ||
    norm === "offline-simulator"
  ) {
    return norm;
  }
  return null;
}

export function formatDemoRuntimeLabel(mode: DemoRuntimeMode): string {
  switch (mode) {
    case "live-origin":
      return "LIVE ORIGIN";
    case "warming-up":
      return "WARMING UP (202)";
    case "edge-fallback":
      return "EDGE FALLBACK";
    case "offline-simulator":
      return "OFFLINE SIMULATOR";
  }
}

export async function fetchSnapshot(
  role: SandboxRole,
): Promise<{
  snapshot: SnapshotPayload;
  cacheStatus: EdgeCacheStatus;
  demoRuntime: DemoRuntimeMode | null;
  fallbackReason: string | null;
}> {
  const res = await fetch("/api/snapshot", {
    method: "GET",
    headers: buildHeaders(role),
  });
  const parsed = await parseBodySafe(res);
  if (!res.ok) {
    const code = extractErrorCode(res.status, parsed);
    throw new ApiRequestError(res.status, code, formatErrorMessage(res.status, code), parsed);
  }
  const rawCache = (res.headers.get("X-Edge-Cache") ?? "").toUpperCase();
  const cacheStatus: EdgeCacheStatus =
    rawCache === "HIT" || rawCache === "STALE" || rawCache === "MISS" ? rawCache : "LOCAL";
  return {
    snapshot: parsed as SnapshotPayload,
    cacheStatus,
    demoRuntime: parseDemoRuntime(res.headers.get("X-Demo-Runtime")),
    fallbackReason: res.headers.get("X-Fallback-Reason"),
  };
}

export async function fetchHealth(
  role: SandboxRole,
): Promise<{
  httpStatus: number;
  data: HealthResponse;
  demoRuntime: DemoRuntimeMode | null;
  fallbackReason: string | null;
}> {
  const res = await fetch("/healthz", {
    method: "GET",
    headers: buildHeaders(role),
  });
  const parsed = (await parseBodySafe(res)) as HealthResponse | undefined;
  if (!res.ok && res.status !== 202) {
    const code = extractErrorCode(res.status, parsed);
    throw new ApiRequestError(res.status, code, formatErrorMessage(res.status, code), parsed);
  }
  return {
    httpStatus: res.status,
    data: parsed ?? { status: res.status === 200 ? "ok" : "warming_up" },
    demoRuntime: parseDemoRuntime(res.headers.get("X-Demo-Runtime")),
    fallbackReason: res.headers.get("X-Fallback-Reason"),
  };
}

export async function pollHealthUntilAwake(opts: {
  role: SandboxRole;
  initialRetryMs?: number;
  targetLabel: string;
  signal?: AbortSignal;
  onProgress: (state: WarmupProgressState) => void;
}): Promise<HealthResponse> {
  const startedAt = Date.now();
  let retryMs = clampRetryMs(opts.initialRetryMs ?? 3000);
  let attempt = 1;

  opts.onProgress({
    active: true,
    attempt,
    retryAfterMs: retryMs,
    targetLabel: opts.targetLabel,
    elapsedMs: 0,
  });

  while (attempt <= 20) {
    await sleepWithAbort(retryMs, opts.signal);
    const { httpStatus, data } = await fetchHealth(opts.role);
    if (httpStatus === 200 && data.status === "ok") {
      opts.onProgress({
        active: false,
        attempt,
        retryAfterMs: retryMs,
        targetLabel: opts.targetLabel,
        elapsedMs: Date.now() - startedAt,
      });
      return data;
    }
    attempt += 1;
    retryMs = clampRetryMs(data.retry_after_ms ?? retryMs);
    opts.onProgress({
      active: true,
      attempt,
      retryAfterMs: retryMs,
      targetLabel: opts.targetLabel,
      elapsedMs: Date.now() - startedAt,
    });
  }

  throw new ApiRequestError(504, "warmup_timeout", "Origin warm-up timed out after 20 health probes.");
}

function clampRetryMs(ms: number): number {
  if (!Number.isFinite(ms) || ms <= 0) return 3000;
  return Math.max(150, Math.min(ms, 10_000));
}

async function requestWithWarmup<T>(opts: {
  url: string;
  method: "GET" | "POST";
  role: SandboxRole;
  body?: unknown;
  targetLabel: string;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
  onRuntimeHeader?: (mode: DemoRuntimeMode | null, reason: string | null) => void;
}): Promise<T> {
  const execute = async (): Promise<Response> => {
    const headers = buildHeaders(
      opts.role,
      opts.body !== undefined ? { "Content-Type": "application/json" } : undefined,
    );
    return fetch(opts.url, {
      method: opts.method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
    });
  };

  let res = await execute();
  let parsed = await parseBodySafe(res);
  opts.onRuntimeHeader?.(
    parseDemoRuntime(res.headers.get("X-Demo-Runtime")),
    res.headers.get("X-Fallback-Reason"),
  );

  let warmupCycles = 0;
  const maxWarmupCycles = 3;
  while (res.status === 202 && warmupCycles < maxWarmupCycles) {
    warmupCycles += 1;
    const warming = parsed as { status?: string; retry_after_ms?: number } | undefined;
    const retryAfterMs = warming?.retry_after_ms ?? 3000;
    if (opts.onWarmupProgress) {
      await pollHealthUntilAwake({
        role: opts.role,
        initialRetryMs: retryAfterMs,
        targetLabel: opts.targetLabel,
        signal: opts.signal,
        onProgress: opts.onWarmupProgress,
      });
    } else {
      await sleepWithAbort(clampRetryMs(retryAfterMs), opts.signal);
    }
    res = await execute();
    parsed = await parseBodySafe(res);
    opts.onRuntimeHeader?.(
      parseDemoRuntime(res.headers.get("X-Demo-Runtime")),
      res.headers.get("X-Fallback-Reason"),
    );
  }

  if (res.status === 202) {
    throw new ApiRequestError(
      504,
      "warmup_timeout",
      "Origin remained in 202 warming_up state after repeated warm-up retries.",
      parsed,
    );
  }

  if (!res.ok) {
    const code = extractErrorCode(res.status, parsed);
    throw new ApiRequestError(res.status, code, formatErrorMessage(res.status, code), parsed);
  }

  return parsed as T;
}

export async function runChaosPreset(opts: {
  preset: ChaosPreset;
  concurrency?: number;
  role: SandboxRole;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
  onRuntimeHeader?: (mode: DemoRuntimeMode | null, reason: string | null) => void;
}): Promise<ChaosRunResult> {
  return requestWithWarmup<ChaosRunResult>({
    url: "/api/chaos/run",
    method: "POST",
    role: opts.role,
    body: {
      preset: opts.preset,
      concurrency: opts.concurrency ?? 20,
    },
    targetLabel: `chaos:${opts.preset}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
    onRuntimeHeader: opts.onRuntimeHeader,
  });
}

export async function runWasiProbe(opts: {
  probe: WasiProbeKind;
  path?: string;
  role: SandboxRole;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
  onRuntimeHeader?: (mode: DemoRuntimeMode | null, reason: string | null) => void;
}): Promise<WasiProbeResponse> {
  return requestWithWarmup<WasiProbeResponse>({
    url: "/api/sandbox/wasi-probe",
    method: "POST",
    role: opts.role,
    body:
      opts.probe === "deny_host_fs"
        ? { probe: opts.probe, path: opts.path ?? "/etc/passwd" }
        : { probe: opts.probe },
    targetLabel: `wasi:${opts.probe}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
    onRuntimeHeader: opts.onRuntimeHeader,
  });
}

export async function runTemporalReplay(opts: {
  injectNondeterminism: boolean;
  role: SandboxRole;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
  onRuntimeHeader?: (mode: DemoRuntimeMode | null, reason: string | null) => void;
}): Promise<TemporalReplayResponse> {
  return requestWithWarmup<TemporalReplayResponse>({
    url: "/api/replay/temporal",
    method: "POST",
    role: opts.role,
    body: {
      inject_nondeterminism: opts.injectNondeterminism,
    },
    targetLabel: opts.injectNondeterminism ? "temporal:mutated" : "temporal:clean",
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
    onRuntimeHeader: opts.onRuntimeHeader,
  });
}

export async function submitSandboxAction(opts: {
  role: SandboxRole;
  actionType: string;
  targetResource: string;
  amountCents: number;
  requireApproval: boolean;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ deduplicated: boolean; action: ActionRecord }> {
  const uniqueSuffix =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID().slice(0, 8)
      : String(Date.now());
  return requestWithWarmup<{ deduplicated: boolean; action: ActionRecord }>({
    url: "/api/actions",
    method: "POST",
    role: opts.role,
    body: {
      idempotency_key: `sandbox-${opts.role}-${uniqueSuffix}`,
      tenant_id: "sandbox",
      action_type: opts.actionType,
      target_resource: opts.targetResource,
      amount_cents: opts.amountCents,
      currency: "USD",
      require_approval: opts.requireApproval,
      requester_id: actorIdForRole(opts.role),
      payload: {
        source: "console-sandbox",
        target_resource: opts.targetResource,
      },
    },
    targetLabel: "submit_action",
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}

export async function approveAction(opts: {
  actionId: string;
  role: SandboxRole;
  comment?: string;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ action: ActionRecord }> {
  return requestWithWarmup<{ action: ActionRecord }>({
    url: `/api/actions/${encodeURIComponent(opts.actionId)}/approve`,
    method: "POST",
    role: opts.role,
    body: {
      approver_id: actorIdForRole(opts.role),
      comment: opts.comment ?? "Approved via sandbox console",
    },
    targetLabel: `approve:${opts.actionId.slice(0, 8)}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}

export async function rejectAction(opts: {
  actionId: string;
  role: SandboxRole;
  reason?: string;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ action: ActionRecord }> {
  return requestWithWarmup<{ action: ActionRecord }>({
    url: `/api/actions/${encodeURIComponent(opts.actionId)}/reject`,
    method: "POST",
    role: opts.role,
    body: {
      approver_id: actorIdForRole(opts.role),
      reason: opts.reason ?? "Rejected via sandbox console",
    },
    targetLabel: `reject:${opts.actionId.slice(0, 8)}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}

export async function reconcileAction(opts: {
  actionId: string;
  resolution: "COMMIT_EXTERNAL" | "ABORT_SAFE";
  role: SandboxRole;
  externalRefId?: string;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ action: ActionRecord }> {
  return requestWithWarmup<{ action: ActionRecord }>({
    url: `/api/actions/${encodeURIComponent(opts.actionId)}/reconcile`,
    method: "POST",
    role: opts.role,
    body: {
      resolution: opts.resolution,
      external_ref_id: opts.externalRefId ?? "",
      actor_id: actorIdForRole(opts.role),
    },
    targetLabel: `reconcile:${opts.actionId.slice(0, 8)}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}

export async function rollbackAction(opts: {
  actionId: string;
  role: SandboxRole;
  reason?: string;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ action: ActionRecord }> {
  return requestWithWarmup<{ action: ActionRecord }>({
    url: `/api/actions/${encodeURIComponent(opts.actionId)}/rollback`,
    method: "POST",
    role: opts.role,
    body: {
      actor_id: actorIdForRole(opts.role),
      reason: opts.reason ?? "Compensating rollback triggered in console",
    },
    targetLabel: `rollback:${opts.actionId.slice(0, 8)}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}

export async function fetchTraceSpans(opts: {
  traceId: string;
  role: SandboxRole;
  signal?: AbortSignal;
  onWarmupProgress?: (state: WarmupProgressState) => void;
}): Promise<{ trace_id: string; spans: OtelSpanRecord[] }> {
  return requestWithWarmup<{ trace_id: string; spans: OtelSpanRecord[] }>({
    url: `/api/traces?trace_id=${encodeURIComponent(opts.traceId)}`,
    method: "GET",
    role: opts.role,
    targetLabel: `trace:${opts.traceId.slice(0, 8)}`,
    signal: opts.signal,
    onWarmupProgress: opts.onWarmupProgress,
  });
}
