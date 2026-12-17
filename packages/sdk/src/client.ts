import { create } from "@bufbuild/protobuf";
import { createClient, type Client, type Transport } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import {
  ActGuardService,
  ApproveActionRequestSchema,
  type ApproveActionResponse,
  ChaosPreset,
  GetActionRequestSchema,
  type GetActionResponse,
  GetSnapshotRequestSchema,
  type GetSnapshotResponse,
  ReconcileActionRequestSchema,
  ReconcileResolution,
  type ReconcileActionResponse,
  RejectActionRequestSchema,
  type RejectActionResponse,
  RollbackActionRequestSchema,
  type RollbackActionResponse,
  RunChaosRequestSchema,
  type RunChaosResponse,
  SubmitActionRequestSchema,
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
      const { data } = await this.requestJson<SubmitActionResponse>("/api/actions", {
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
      return data;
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
      const { data } = await this.requestJson<GetActionResponse>(
        `/api/actions/${encodeURIComponent(actionId)}`,
        { method: "GET" },
      );
      return data;
    }

    const req = create(GetActionRequestSchema, { actionId });
    return this.rpcClient.getAction(req);
  }

  async approveAction(input: ApproveActionInput): Promise<ApproveActionResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<ApproveActionResponse>(
        `/api/actions/${encodeURIComponent(input.actionId)}/approve`,
        {
          method: "POST",
          body: JSON.stringify({
            approver_id: input.approverId,
            comment: input.comment ?? "",
          }),
        },
      );
      return data;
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
      const { data } = await this.requestJson<RejectActionResponse>(
        `/api/actions/${encodeURIComponent(input.actionId)}/reject`,
        {
          method: "POST",
          body: JSON.stringify({
            approver_id: input.approverId,
            reason: input.reason ?? "",
          }),
        },
      );
      return data;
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
      const { data } = await this.requestJson<ReconcileActionResponse>(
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
      return data;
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
      const { data } = await this.requestJson<RollbackActionResponse>(
        `/api/actions/${encodeURIComponent(input.actionId)}/rollback`,
        {
          method: "POST",
          body: JSON.stringify({
            actor_id: input.actorId,
            reason: input.reason ?? "",
          }),
        },
      );
      return data;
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
      const { data } = await this.requestJson<GetSnapshotResponse>(
        `/api/snapshot?limit=${encodeURIComponent(String(limit))}`,
        { method: "GET" },
      );
      return data;
    }

    const req = create(GetSnapshotRequestSchema, { limit });
    return this.rpcClient.getSnapshot(req);
  }

  async runChaos(input: RunChaosInput): Promise<RunChaosResponse> {
    if (this.mode === "rest") {
      const { data } = await this.requestJson<RunChaosResponse>("/api/chaos/run", {
        method: "POST",
        body: JSON.stringify({
          preset: chaosPresetToRestString(input.preset),
          concurrency: input.concurrency ?? 20,
        }),
      });
      return data;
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
