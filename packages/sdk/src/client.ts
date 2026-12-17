import { create, type JsonObject } from "@bufbuild/protobuf";
import {
  TimestampSchema,
  timestampDate,
  timestampFromDate,
  type Timestamp,
} from "@bufbuild/protobuf/wkt";
import { createClient, type Client, type Transport } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import {
  ActGuardService,
  ActionSchema,
  ActionState,
  ActionTransitionSchema,
  ApproveActionRequestSchema,
  ApproveActionResponseSchema,
  ChaosPreset,
  ChaosRunSchema,
  GetActionRequestSchema,
  GetActionResponseSchema,
  GetSnapshotRequestSchema,
  GetSnapshotResponseSchema,
  OracleCheckSchema,
  OracleVerdictSchema,
  OtelSpanSchema,
  OutboxEventSchema,
  ReconcileActionRequestSchema,
  ReconcileActionResponseSchema,
  ReconcileResolution,
  RejectActionRequestSchema,
  RejectActionResponseSchema,
  RiskTier,
  RollbackActionRequestSchema,
  RollbackActionResponseSchema,
  RunChaosRequestSchema,
  RunChaosResponseSchema,
  SnapshotMetricsSchema,
  SubmitActionRequestSchema,
  SubmitActionResponseSchema,
  type Action,
  type ActionTransition,
  type ApproveActionResponse,
  type ChaosRun,
  type GetActionResponse,
  type GetSnapshotResponse,
  type OracleCheck,
  type OracleVerdict,
  type OtelSpan,
  type OutboxEvent,
  type ReconcileActionResponse,
  type RejectActionResponse,
  type RollbackActionResponse,
  type RunChaosResponse,
  type SnapshotMetrics,
  type SubmitActionResponse,
} from "./gen/actguard/v1/actguard_pb.js";

export type SandboxRoleName = "viewer" | "operator" | "approver";

export interface ActGuardClientOptions {
  baseUrl: string;
  bearerToken?: string;
  originSecret?: string;
  sandboxRole?: SandboxRoleName;
  actorId?: string;
  transportMode?: "connect" | "rest";
  transport?: Transport;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
}

export interface SubmitActionInput {
  idempotencyKey: string;
  tenantId?: string;
  actionType: string;
  targetResource: string;
  amountCents?: bigint | number;
  currency?: string;
  payloadJson?: string;
  requireApproval?: boolean;
  requesterId?: string;
}

export interface ApproveActionInput {
  actionId: string;
  approverId: string;
  comment?: string;
}

export interface RejectActionInput {
  actionId: string;
  approverId: string;
  reason?: string;
}

export interface ReconcileActionInput {
  actionId: string;
  resolution: ReconcileResolution;
  externalRefId?: string;
  actorId: string;
}

export interface RollbackActionInput {
  actionId: string;
  actorId: string;
  reason?: string;
}

export interface RunChaosInput {
  preset: ChaosPreset;
  concurrency?: number;
}

export interface RestOtelSpan {
  seq_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  name: string;
  service_name: string;
  status_code: string;
  attributes: Record<string, unknown>;
  start_time_ns: string;
  duration_ns: string;
  created_at?: string;
}

export interface RestTraceResponse {
  trace_id: string;
  spans: RestOtelSpan[];
}

export interface HealthResponse {
  status: string;
  httpStatus: number;
  pid?: number;
  rss_bytes?: number;
  veriledger_connected?: boolean;
  max_inflight_chaos?: number;
  retry_after_ms?: number;
}

export class ActGuardHttpError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, message: string, body?: unknown) {
    super(message);
    this.name = "ActGuardHttpError";
    this.status = status;
    this.body = body;
  }
}

function chaosPresetToRestString(preset: ChaosPreset): string {
  switch (preset) {
    case ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC:
      return "concurrent_refund_hmac_rbac";
    case ChaosPreset.MIDFLIGHT_CRASH_RECONCILE:
      return "midflight_crash_reconcile";
    case ChaosPreset.MCP_TOOL_SMUGGLING:
      return "mcp_tool_smuggling";
    default:
      throw new Error(`Unsupported ChaosPreset: ${preset}`);
  }
}

function reconcileResolutionToRestString(resolution: ReconcileResolution): string {
  switch (resolution) {
    case ReconcileResolution.COMMIT_EXTERNAL:
      return "COMMIT_EXTERNAL";
    case ReconcileResolution.ABORT_SAFE:
      return "ABORT_SAFE";
    default:
      throw new Error(`Unsupported ReconcileResolution: ${resolution}`);
  }
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function pick(record: JsonRecord, snake: string, camel?: string): unknown {
  if (record[snake] !== undefined) return record[snake];
  if (camel && record[camel] !== undefined) return record[camel];
  return undefined;
}

function toStringVal(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return "";
}

function toJsonStringVal(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  return JSON.stringify(value);
}

function toNumberVal(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (typeof value === "bigint") return Number(value);
  return fallback;
}

function toBigIntVal(value: unknown, fallback = 0n): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isFinite(value)) {
    return BigInt(Math.trunc(value));
  }
  if (typeof value === "string" && value.trim() !== "") {
    const trimmed = value.trim();
    try {
      return BigInt(trimmed);
    } catch {
      const parsed = Number(trimmed);
      if (Number.isFinite(parsed)) {
        return BigInt(Math.trunc(parsed));
      }
    }
  }
  return fallback;
}

function toBoolVal(value: unknown): boolean {
  return value === true;
}

function attachTimestampToJson(ts: Timestamp, iso: string): Timestamp {
  Object.defineProperty(ts, "toJSON", {
    value: () => iso,
    enumerable: false,
    configurable: true,
  });
  return ts;
}

function normalizeTimestamp(value: unknown): Timestamp | undefined {
  if (value === null || value === undefined || value === "") {
    return undefined;
  }
  if (isRecord(value) && ("seconds" in value || "nanos" in value)) {
    const ts = create(TimestampSchema, {
      seconds: toBigIntVal(value.seconds, 0n),
      nanos: toNumberVal(value.nanos, 0),
    });
    return attachTimestampToJson(ts, timestampDate(ts).toISOString());
  }
  if (typeof value === "string" || value instanceof Date) {
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) {
      return undefined;
    }
    const ts = timestampFromDate(date);
    return attachTimestampToJson(ts, date.toISOString());
  }
  return undefined;
}

function parseActionState(value: unknown): ActionState {
  if (typeof value === "number" && Number.isInteger(value) && value in ActionState) {
    return value as ActionState;
  }
  if (typeof value === "string") {
    const normalized = value.trim().toUpperCase().replace(/^ACTION_STATE_/, "");
    switch (normalized) {
      case "PENDING_APPROVAL":
        return ActionState.PENDING_APPROVAL;
      case "APPROVED":
        return ActionState.APPROVED;
      case "REJECTED":
        return ActionState.REJECTED;
      case "IN_FLIGHT":
        return ActionState.IN_FLIGHT;
      case "COMPLETED":
        return ActionState.COMPLETED;
      case "FAILED":
        return ActionState.FAILED;
      case "NEEDS_RECONCILIATION":
        return ActionState.NEEDS_RECONCILIATION;
      case "ROLLED_BACK":
        return ActionState.ROLLED_BACK;
      case "QUEUED":
        return ActionState.QUEUED;
      case "UNSPECIFIED":
      default:
        return ActionState.UNSPECIFIED;
    }
  }
  return ActionState.UNSPECIFIED;
}

function parseRiskTier(value: unknown): RiskTier {
  if (typeof value === "number" && Number.isInteger(value) && value in RiskTier) {
    return value as RiskTier;
  }
  if (typeof value === "string") {
    const normalized = value.trim().toUpperCase().replace(/^RISK_TIER_/, "");
    switch (normalized) {
      case "READ_AUTO":
        return RiskTier.READ_AUTO;
      case "WRITE_APPROVAL_REQUIRED":
        return RiskTier.WRITE_APPROVAL_REQUIRED;
      case "BLOCKED":
        return RiskTier.BLOCKED;
      case "UNSPECIFIED":
      default:
        return RiskTier.UNSPECIFIED;
    }
  }
  return RiskTier.UNSPECIFIED;
}

function parseChaosPreset(value: unknown): ChaosPreset {
  if (typeof value === "number" && Number.isInteger(value) && value in ChaosPreset) {
    return value as ChaosPreset;
  }
  if (typeof value === "string") {
    const normalized = value.trim().toUpperCase().replace(/^CHAOS_PRESET_/, "");
    switch (normalized) {
      case "CONCURRENT_REFUND_HMAC_RBAC":
        return ChaosPreset.CONCURRENT_REFUND_HMAC_RBAC;
      case "MIDFLIGHT_CRASH_RECONCILE":
        return ChaosPreset.MIDFLIGHT_CRASH_RECONCILE;
      case "MCP_TOOL_SMUGGLING":
        return ChaosPreset.MCP_TOOL_SMUGGLING;
      case "UNSPECIFIED":
      default:
        return ChaosPreset.UNSPECIFIED;
    }
  }
  return ChaosPreset.UNSPECIFIED;
}

function normalizeJsonObject(value: unknown): JsonObject | undefined {
  if (isRecord(value)) {
    return value as JsonObject;
  }
  if (typeof value === "string" && value.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(value);
      if (isRecord(parsed)) {
        return parsed as JsonObject;
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function normalizeAction(raw: unknown): Action {
  const r = isRecord(raw) ? raw : {};
  return create(ActionSchema, {
    id: toStringVal(r.id),
    idempotencyKey: toStringVal(pick(r, "idempotency_key", "idempotencyKey")),
    tenantId: toStringVal(pick(r, "tenant_id", "tenantId")),
    actionType: toStringVal(pick(r, "action_type", "actionType")),
    targetResource: toStringVal(pick(r, "target_resource", "targetResource")),
    payloadJson: toJsonStringVal(pick(r, "payload_json", "payloadJson") ?? r.payload),
    rollbackDeltaJson: toJsonStringVal(
      pick(r, "rollback_delta_json", "rollbackDeltaJson") ?? r.rollback_delta,
    ),
    amountCents: toBigIntVal(pick(r, "amount_cents", "amountCents"), 0n),
    currency: toStringVal(r.currency),
    state: parseActionState(r.state),
    riskTier: parseRiskTier(pick(r, "risk_tier", "riskTier")),
    requesterId: toStringVal(pick(r, "requester_id", "requesterId")),
    approverId: toStringVal(pick(r, "approver_id", "approverId")),
    leaseOwner: toStringVal(pick(r, "lease_owner", "leaseOwner")),
    leaseExpiresAt: normalizeTimestamp(pick(r, "lease_expires_at", "leaseExpiresAt")),
    attemptCount: toNumberVal(pick(r, "attempt_count", "attemptCount"), 0),
    externalRefId: toStringVal(pick(r, "external_ref_id", "externalRefId")),
    lastError: toStringVal(pick(r, "last_error", "lastError")),
    traceId: toStringVal(pick(r, "trace_id", "traceId")),
    createdAt: normalizeTimestamp(pick(r, "created_at", "createdAt")),
    updatedAt: normalizeTimestamp(pick(r, "updated_at", "updatedAt")),
    completedAt: normalizeTimestamp(pick(r, "completed_at", "completedAt")),
  });
}

function normalizeActionTransition(raw: unknown): ActionTransition {
  const r = isRecord(raw) ? raw : {};
  return create(ActionTransitionSchema, {
    id: toStringVal(r.id),
    actionId: toStringVal(pick(r, "action_id", "actionId")),
    fromState: toStringVal(pick(r, "from_state", "fromState")),
    toState: toStringVal(pick(r, "to_state", "toState")),
    actorId: toStringVal(pick(r, "actor_id", "actorId")),
    reason: toStringVal(r.reason),
    traceId: toStringVal(pick(r, "trace_id", "traceId")),
    createdAt: normalizeTimestamp(pick(r, "created_at", "createdAt")),
  });
}

function normalizeOutboxEvent(raw: unknown): OutboxEvent {
  const r = isRecord(raw) ? raw : {};
  return create(OutboxEventSchema, {
    id: toStringVal(r.id),
    aggregateId: toStringVal(pick(r, "aggregate_id", "aggregateId")),
    topic: toStringVal(r.topic),
    eventType: toStringVal(pick(r, "event_type", "eventType")),
    payloadJson: toJsonStringVal(pick(r, "payload_json", "payloadJson") ?? r.payload),
    status: toStringVal(r.status),
    attempts: toNumberVal(r.attempts, 0),
    nextAttemptAt: normalizeTimestamp(pick(r, "next_attempt_at", "nextAttemptAt")),
    publishedAt: normalizeTimestamp(pick(r, "published_at", "publishedAt")),
    createdAt: normalizeTimestamp(pick(r, "created_at", "createdAt")),
  });
}

function normalizeOtelSpan(raw: unknown): OtelSpan {
  const r = isRecord(raw) ? raw : {};
  return create(OtelSpanSchema, {
    seqId: toStringVal(pick(r, "seq_id", "seqId")),
    traceId: toStringVal(pick(r, "trace_id", "traceId")),
    spanId: toStringVal(pick(r, "span_id", "spanId")),
    parentSpanId: toStringVal(pick(r, "parent_span_id", "parentSpanId")),
    name: toStringVal(r.name),
    serviceName: toStringVal(pick(r, "service_name", "serviceName")),
    statusCode: toStringVal(pick(r, "status_code", "statusCode")),
    attributes: normalizeJsonObject(r.attributes),
    startTimeNs: toStringVal(pick(r, "start_time_ns", "startTimeNs")),
    durationNs: toStringVal(pick(r, "duration_ns", "durationNs")),
    createdAt: normalizeTimestamp(pick(r, "created_at", "createdAt")),
  });
}

function normalizeOracleCheck(raw: unknown): OracleCheck {
  const r = isRecord(raw) ? raw : {};
  return create(OracleCheckSchema, {
    name: toStringVal(r.name),
    passed: toBoolVal(r.passed),
    expected: toStringVal(r.expected),
    actual: toStringVal(r.actual),
  });
}

function normalizeOracleVerdict(raw: unknown): OracleVerdict | undefined {
  let candidate: unknown = raw;
  if (typeof candidate === "string" && candidate.trim() !== "") {
    try {
      candidate = JSON.parse(candidate);
    } catch {
      return undefined;
    }
  }
  if (!isRecord(candidate)) {
    return undefined;
  }
  return create(OracleVerdictSchema, {
    passed: toBoolVal(candidate.passed),
    summary: toStringVal(candidate.summary),
    checks: Array.isArray(candidate.checks)
      ? candidate.checks.map(normalizeOracleCheck)
      : [],
  });
}

function normalizeChaosRun(raw: unknown): ChaosRun {
  const r = isRecord(raw) ? raw : {};
  return create(ChaosRunSchema, {
    id: toStringVal(r.id),
    preset: parseChaosPreset(r.preset),
    traceId: toStringVal(pick(r, "trace_id", "traceId")),
    passed: toBoolVal(r.passed),
    verdict: normalizeOracleVerdict(r.verdict),
    durationMs: toNumberVal(pick(r, "duration_ms", "durationMs"), 0),
    createdAt: normalizeTimestamp(pick(r, "created_at", "createdAt")),
  });
}

function normalizeSnapshotMetrics(raw: unknown): SnapshotMetrics | undefined {
  if (!isRecord(raw)) return undefined;
  return create(SnapshotMetricsSchema, {
    totalActions: toNumberVal(pick(raw, "total_actions", "totalActions"), 0),
    inFlight: toNumberVal(pick(raw, "in_flight", "inFlight"), 0),
    needsReconciliation: toNumberVal(
      pick(raw, "needs_reconciliation", "needsReconciliation"),
      0,
    ),
    completed: toNumberVal(raw.completed, 0),
    rejected: toNumberVal(raw.rejected, 0),
  });
}

function normalizeSubmitActionResponse(raw: unknown): SubmitActionResponse {
  const r = isRecord(raw) ? raw : {};
  return create(SubmitActionResponseSchema, {
    action: r.action !== undefined && r.action !== null ? normalizeAction(r.action) : undefined,
    deduplicated: toBoolVal(r.deduplicated),
  });
}

function normalizeGetActionResponse(raw: unknown): GetActionResponse {
  const r = isRecord(raw) ? raw : {};
  return create(GetActionResponseSchema, {
    action: r.action !== undefined && r.action !== null ? normalizeAction(r.action) : undefined,
    transitions: Array.isArray(r.transitions)
      ? r.transitions.map(normalizeActionTransition)
      : [],
  });
}

type ActionCarrierResponse =
  | ApproveActionResponse
  | RejectActionResponse
  | ReconcileActionResponse
  | RollbackActionResponse;

function normalizeActionResponse<T extends ActionCarrierResponse>(
  schema:
    | typeof ApproveActionResponseSchema
    | typeof RejectActionResponseSchema
    | typeof ReconcileActionResponseSchema
    | typeof RollbackActionResponseSchema,
  raw: unknown,
): T {
  const r = isRecord(raw) ? raw : {};
  return create(schema, {
    action: r.action !== undefined && r.action !== null ? normalizeAction(r.action) : undefined,
  }) as T;
}

function normalizeGetSnapshotResponse(raw: unknown): GetSnapshotResponse {
  const r = isRecord(raw) ? raw : {};
  const outboxRaw = pick(r, "outbox_events", "outboxEvents");
  const spansRaw = pick(r, "otel_spans", "otelSpans");
  const chaosRaw = pick(r, "chaos_runs", "chaosRuns");
  return create(GetSnapshotResponseSchema, {
    actions: Array.isArray(r.actions) ? r.actions.map(normalizeAction) : [],
    outboxEvents: Array.isArray(outboxRaw) ? outboxRaw.map(normalizeOutboxEvent) : [],
    otelSpans: Array.isArray(spansRaw) ? spansRaw.map(normalizeOtelSpan) : [],
    chaosRuns: Array.isArray(chaosRaw) ? chaosRaw.map(normalizeChaosRun) : [],
    metrics: normalizeSnapshotMetrics(r.metrics),
    generatedAt: normalizeTimestamp(pick(r, "generated_at", "generatedAt")),
  });
}

function normalizeRunChaosResponse(raw: unknown): RunChaosResponse {
  const r = isRecord(raw) ? raw : {};
  return create(RunChaosResponseSchema, {
    runId: toStringVal(pick(r, "run_id", "runId")),
    preset: parseChaosPreset(r.preset),
    verdict: normalizeOracleVerdict(r.verdict),
    traceId: toStringVal(pick(r, "trace_id", "traceId")),
    durationMs: toNumberVal(pick(r, "duration_ms", "durationMs"), 0),
  });
}

export class ActGuardClient {
  readonly baseUrl: string;
  private readonly mode: "connect" | "rest";
  private readonly rpcClient: Client<typeof ActGuardService>;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly options: ActGuardClientOptions;

  constructor(options: ActGuardClientOptions) {
    if (!options.baseUrl) {
      throw new Error("ActGuardClient requires a non-empty baseUrl");
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.options = options;
    this.mode = options.transportMode ?? "connect";

    const rawFetch = options.fetch ?? globalThis.fetch;
    this.fetchImpl = async (input, init) => {
      const headers = new Headers(init?.headers);
      if (options.bearerToken) {
        headers.set("Authorization", `Bearer ${options.bearerToken}`);
      }
      if (options.originSecret) {
        headers.set("X-Origin-Secret", options.originSecret);
      }
      if (options.sandboxRole) {
        headers.set("X-Sandbox-Role", options.sandboxRole);
      }
      if (options.actorId) {
        headers.set("X-Actor-Id", options.actorId);
      }

      const signal =
        init?.signal ??
        (options.timeoutMs && options.timeoutMs > 0
          ? AbortSignal.timeout(options.timeoutMs)
          : undefined);

      return rawFetch(input, {
        ...init,
        headers,
        signal,
      });
    };

    const transport =
      options.transport ??
      createConnectTransport({
        baseUrl: this.baseUrl,
        fetch: this.fetchImpl,
        useBinaryFormat: false,
      });

    this.rpcClient = createClient(ActGuardService, transport);
  }

  private async requestJson<T>(
    path: string,
    init?: RequestInit,
  ): Promise<{ status: number; data: T }> {
    const headers = new Headers(init?.headers);
    if (init?.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    headers.set("Accept", "application/json");

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });

    const text = await response.text();
    let parsed: unknown = undefined;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!response.ok && response.status !== 202) {
      const errMsg =
        typeof parsed === "object" && parsed !== null && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : `HTTP ${response.status}`;
      throw new ActGuardHttpError(response.status, errMsg, parsed);
    }

    return {
      status: response.status,
      data: parsed as T,
    };
  }

  async submitAction(input: SubmitActionInput): Promise<SubmitActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>("/api/actions", {
        method: "POST",
        body: JSON.stringify({
          idempotency_key: input.idempotencyKey,
          tenant_id: input.tenantId ?? "sandbox",
          action_type: input.actionType,
          target_resource: input.targetResource,
          amount_cents: Number(input.amountCents ?? 0),
          currency: input.currency ?? "USD",
          payload_json: input.payloadJson ?? "{}",
          require_approval: input.requireApproval ?? true,
          requester_id: input.requesterId ?? this.options.actorId ?? "sdk-client",
        }),
      });
      return normalizeSubmitActionResponse(data);
    }

    const req = create(SubmitActionRequestSchema, {
      idempotencyKey: input.idempotencyKey,
      tenantId: input.tenantId ?? "sandbox",
      actionType: input.actionType,
      targetResource: input.targetResource,
      amountCents: BigInt(input.amountCents ?? 0),
      currency: input.currency ?? "USD",
      payloadJson: input.payloadJson ?? "{}",
      requireApproval: input.requireApproval ?? true,
      requesterId: input.requesterId ?? this.options.actorId ?? "sdk-client",
    });
    return this.rpcClient.submitAction(req);
  }

  async getAction(actionId: string): Promise<GetActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/actions/${encodeURIComponent(actionId)}`,
        { method: "GET" },
      );
      return normalizeGetActionResponse(data);
    }

    const req = create(GetActionRequestSchema, { actionId });
    return this.rpcClient.getAction(req);
  }

  async approveAction(input: ApproveActionInput): Promise<ApproveActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/actions/${encodeURIComponent(input.actionId)}/approve`,
        {
          method: "POST",
          body: JSON.stringify({
            approver_id: input.approverId,
            comment: input.comment ?? "",
          }),
        },
      );
      return normalizeActionResponse<ApproveActionResponse>(ApproveActionResponseSchema, data);
    }

    const req = create(ApproveActionRequestSchema, {
      actionId: input.actionId,
      approverId: input.approverId,
      comment: input.comment ?? "",
    });
    return this.rpcClient.approveAction(req);
  }

  async rejectAction(input: RejectActionInput): Promise<RejectActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/actions/${encodeURIComponent(input.actionId)}/reject`,
        {
          method: "POST",
          body: JSON.stringify({
            approver_id: input.approverId,
            reason: input.reason ?? "",
          }),
        },
      );
      return normalizeActionResponse<RejectActionResponse>(RejectActionResponseSchema, data);
    }

    const req = create(RejectActionRequestSchema, {
      actionId: input.actionId,
      approverId: input.approverId,
      reason: input.reason ?? "",
    });
    return this.rpcClient.rejectAction(req);
  }

  async reconcileAction(input: ReconcileActionInput): Promise<ReconcileActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/actions/${encodeURIComponent(input.actionId)}/reconcile`,
        {
          method: "POST",
          body: JSON.stringify({
            resolution: reconcileResolutionToRestString(input.resolution),
            external_ref_id: input.externalRefId ?? "",
            actor_id: input.actorId,
          }),
        },
      );
      return normalizeActionResponse<ReconcileActionResponse>(
        ReconcileActionResponseSchema,
        data,
      );
    }

    const req = create(ReconcileActionRequestSchema, {
      actionId: input.actionId,
      resolution: input.resolution,
      externalRefId: input.externalRefId ?? "",
      actorId: input.actorId,
    });
    return this.rpcClient.reconcileAction(req);
  }

  async rollbackAction(input: RollbackActionInput): Promise<RollbackActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/actions/${encodeURIComponent(input.actionId)}/rollback`,
        {
          method: "POST",
          body: JSON.stringify({
            actor_id: input.actorId,
            reason: input.reason ?? "",
          }),
        },
      );
      return normalizeActionResponse<RollbackActionResponse>(
        RollbackActionResponseSchema,
        data,
      );
    }

    const req = create(RollbackActionRequestSchema, {
      actionId: input.actionId,
      actorId: input.actorId,
      reason: input.reason ?? "",
    });
    return this.rpcClient.rollbackAction(req);
  }

  async getSnapshot(limit = 50): Promise<GetSnapshotResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>(
        `/api/snapshot?limit=${encodeURIComponent(String(limit))}`,
        { method: "GET" },
      );
      return normalizeGetSnapshotResponse(data);
    }

    const req = create(GetSnapshotRequestSchema, { limit });
    return this.rpcClient.getSnapshot(req);
  }

  async runChaos(input: RunChaosInput): Promise<RunChaosResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<unknown>("/api/chaos/run", {
        method: "POST",
        body: JSON.stringify({
          preset: chaosPresetToRestString(input.preset),
          concurrency: input.concurrency ?? 20,
        }),
      });
      return normalizeRunChaosResponse(data);
    }

    const req = create(RunChaosRequestSchema, {
      preset: input.preset,
      concurrency: input.concurrency ?? 20,
    });
    return this.rpcClient.runChaos(req);
  }

  async getTraces(traceId: string): Promise<RestTraceResponse> {
    const query = traceId ? `?trace_id=${encodeURIComponent(traceId)}` : "";
    const { data } = await this.requestJson<RestTraceResponse>(`/api/traces${query}`, {
      method: "GET",
    });
    return data;
  }

  async getHealth(): Promise<HealthResponse> {
    const { status, data } = await this.requestJson<Omit<HealthResponse, "httpStatus">>(
      "/healthz",
      { method: "GET" },
    );
    return {
      ...data,
      httpStatus: status,
    };
  }
}
