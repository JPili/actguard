export type SandboxRole = "viewer" | "operator" | "approver";

export type EdgeCacheStatus = "HIT" | "STALE" | "MISS" | "LOCAL";

export type DemoRuntimeMode =
  | "live-origin"
  | "edge-fallback"
  | "warming-up"
  | "offline-simulator";

export type WasiProbeKind = "deny_host_fs" | "compute_fuel";

export interface WasiProbeResponse {
  status: "blocked" | "ok";
  escaped: boolean;
  exit_code: number;
  fuel_used: number;
  runtime: "wazero" | "edge-sim" | string;
}

export interface TemporalReplayResponse {
  replayed: boolean;
  nondeterministic_error: boolean;
  error?: string;
  events_replayed: number;
  sdk: "temporal-go-replayer" | "edge-sim" | string;
}

export type ActionState =
  | "QUEUED"
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "IN_FLIGHT"
  | "COMPLETED"
  | "FAILED"
  | "NEEDS_RECONCILIATION"
  | "ROLLED_BACK";

export type RiskTier = "READ_AUTO" | "WRITE_APPROVAL_REQUIRED" | "BLOCKED";

export interface ActionRecord {
  id: string;
  idempotency_key: string;
  tenant_id: string;
  action_type: string;
  target_resource: string;
  payload?: unknown;
  rollback_delta?: unknown;
  amount_cents: number;
  currency: string;
  state: ActionState;
  risk_tier: RiskTier;
  requester_id: string;
  approver_id?: string | null;
  lease_owner?: string | null;
  lease_expires_at?: string | null;
  attempt_count: number;
  external_ref_id?: string | null;
  last_error?: string | null;
  trace_id: string;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface OutboxEventRecord {
  id: string;
  aggregate_id: string;
  topic: string;
  event_type: string;
  status: "PENDING" | "PUBLISHED" | "DEAD_LETTER";
  attempts: number;
  created_at: string;
}

export interface OtelSpanRecord {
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

export interface OracleCheck {
  name: string;
  passed: boolean;
  expected: string;
  actual: string;
}

export interface OracleVerdict {
  passed: boolean;
  summary: string;
  checks: OracleCheck[];
}

export interface ChaosRunRecord {
  id: string;
  preset: ChaosPreset;
  trace_id: string;
  passed: boolean;
  verdict: OracleVerdict | string;
  duration_ms: number;
  created_at: string;
}

export interface SnapshotMetrics {
  total_actions: number;
  in_flight: number;
  needs_reconciliation: number;
  completed: number;
  rejected: number;
}

export interface SnapshotPayload {
  actions: ActionRecord[];
  outbox_events: OutboxEventRecord[];
  otel_spans: OtelSpanRecord[];
  chaos_runs: ChaosRunRecord[];
  metrics: SnapshotMetrics;
  generated_at: string;
}

export type ChaosPreset =
  | "concurrent_refund_hmac_rbac"
  | "midflight_crash_reconcile"
  | "mcp_tool_smuggling";

export interface ChaosRunResult {
  run_id: string;
  preset: ChaosPreset;
  trace_id: string;
  duration_ms: number;
  verdict: OracleVerdict;
}

export interface HealthResponse {
  status: string;
  pid?: number;
  rss_bytes?: number;
  veriledger_connected?: boolean;
  max_inflight_chaos?: number;
  retry_after_ms?: number;
}

export interface WarmupProgressState {
  active: boolean;
  attempt: number;
  retryAfterMs: number;
  targetLabel: string;
  elapsedMs: number;
}
