"use client";

import React, { useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Database,
  GitBranch,
  Plus,
  RotateCcw,
} from "lucide-react";
import type {
  ActionRecord,
  ActionState,
  ChaosRunRecord,
  OutboxEventRecord,
  SandboxRole,
  SnapshotMetrics,
} from "@/lib/types";

export type LedgerTabId = "actions" | "outbox" | "chaos";

interface LedgerTabsProps {
  role: SandboxRole;
  actions: ActionRecord[];
  outboxEvents: OutboxEventRecord[];
  chaosRuns: ChaosRunRecord[];
  metrics: SnapshotMetrics;
  busyActionId: string | null;
  submittingAction: boolean;
  banner: { kind: "error" | "ok"; message: string } | null;
  onApprove: (actionId: string) => void;
  onReject: (actionId: string) => void;
  onReconcile: (actionId: string, resolution: "COMMIT_EXTERNAL" | "ABORT_SAFE") => void;
  onRollback: (actionId: string) => void;
  onSubmitAction: (input: {
    actionType: string;
    targetResource: string;
    amountCents: number;
    requireApproval: boolean;
  }) => Promise<void>;
  onSelectTrace: (traceId: string) => void;
  onClearBanner: () => void;
}

const TABS: ReadonlyArray<{ id: LedgerTabId; label: string }> = [
  { id: "actions", label: "Actions & Leases" },
  { id: "outbox", label: "Outbox Events" },
  { id: "chaos", label: "Chaos Runs" },
];

function stateBadgeClass(state: ActionState): string {
  switch (state) {
    case "COMPLETED":
    case "APPROVED":
      return "badge badge--pass";
    case "NEEDS_RECONCILIATION":
      return "badge badge--quarantine";
    case "REJECTED":
    case "FAILED":
      return "badge badge--fail";
    case "IN_FLIGHT":
    case "PENDING_APPROVAL":
      return "badge badge--inflight";
    default:
      return "badge";
  }
}

function formatMoney(cents: number, currency: string): string {
  const code = currency || "USD";
  return `${code} ${(cents / 100).toFixed(2)}`;
}

export function LedgerTabs({
  role,
  actions,
  outboxEvents,
  chaosRuns,
  metrics,
  busyActionId,
  submittingAction,
  banner,
  onApprove,
  onReject,
  onReconcile,
  onRollback,
  onSubmitAction,
  onSelectTrace,
  onClearBanner,
}: LedgerTabsProps) {
  const [activeTab, setActiveTab] = useState<LedgerTabId>("actions");
  const [showSubmitForm, setShowSubmitForm] = useState(false);
  const [actionType, setActionType] = useState("stripe.refund");
  const [targetResource, setTargetResource] = useState("ch_sandbox_demo");
  const [amountCents, setAmountCents] = useState("2500");

  const tabButtonRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") {
      nextIdx = (idx + 1) % TABS.length;
    } else if (e.key === "ArrowLeft") {
      nextIdx = (idx - 1 + TABS.length) % TABS.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = TABS.length - 1;
    }
    if (nextIdx !== null) {
      e.preventDefault();
      setActiveTab(TABS[nextIdx].id);
      tabButtonRefs.current[nextIdx]?.focus();
    }
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedCents = Math.max(0, Number.parseInt(amountCents, 10) || 0);
    await onSubmitAction({
      actionType: actionType.trim() || "stripe.refund",
      targetResource: targetResource.trim() || "ch_sandbox_demo",
      amountCents: parsedCents,
      requireApproval: true,
    });
    setShowSubmitForm(false);
  };

  return (
    <section className="sheet-panel" aria-labelledby="ledger-heading">
      <div className="sheet-header">
        <div className="sheet-header-group">
          <h2 id="ledger-heading" className="sheet-heading">
            <Database size={16} strokeWidth={2} aria-hidden="true" />
            <span>PostgreSQL State &amp; Audit Ledger</span>
          </h2>

          <div className="tab-bar" role="tablist" aria-label="Ledger tables">
            {TABS.map((tab, idx) => {
              const count =
                tab.id === "actions"
                  ? actions.length
                  : tab.id === "outbox"
                    ? outboxEvents.length
                    : chaosRuns.length;
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    tabButtonRefs.current[idx] = el;
                  }}
                  id={`tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  aria-controls={`panel-${tab.id}`}
                  tabIndex={activeTab === tab.id ? 0 : -1}
                  className="tab-btn"
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                >
                  <span>{tab.label}</span>
                  <span className="tab-count">({count})</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="sheet-header-actions">
          <div className="telemetry-inline" aria-label="Ledger summary counts">
            <span>Total {metrics.total_actions}</span>
            <span>In-Flight {metrics.in_flight}</span>
            <span className={metrics.needs_reconciliation > 0 ? "telemetry-quarantine" : undefined}>
              Quarantine {metrics.needs_reconciliation}
            </span>
            <span>Completed {metrics.completed}</span>
            <span>Rejected {metrics.rejected}</span>
          </div>

          <button
            type="button"
            className="btn btn-compact"
            aria-expanded={showSubmitForm}
            aria-controls="submit-action-form"
            onClick={() => setShowSubmitForm((prev) => !prev)}
          >
            <Plus size={13} strokeWidth={2} aria-hidden="true" />
            <span>Submit Action</span>
          </button>
        </div>
      </div>

      {showSubmitForm && (
        <form id="submit-action-form" className="form-inline" onSubmit={handleCreateSubmit}>
          <div className="field-group">
            <label htmlFor="submit-action-type" className="field-label">
              Action Type
            </label>
            <select
              id="submit-action-type"
              className="field-select"
              value={actionType}
              onChange={(e) => setActionType(e.target.value)}
            >
              <option value="stripe.refund">stripe.refund</option>
              <option value="orders.cancel">orders.cancel</option>
            </select>
          </div>
          <div className="field-group">
            <label htmlFor="submit-target-resource" className="field-label">
              Target Resource
            </label>
            <input
              id="submit-target-resource"
              className="field-input"
              type="text"
              value={targetResource}
              onChange={(e) => setTargetResource(e.target.value)}
              required
            />
          </div>
          <div className="field-group">
            <label htmlFor="submit-amount-cents" className="field-label">
              Amount (cents)
            </label>
            <input
              id="submit-amount-cents"
              className="field-input tabular-nums"
              type="number"
              min={0}
              value={amountCents}
              onChange={(e) => setAmountCents(e.target.value)}
            />
          </div>
          <button
            type="submit"
            className="btn btn-compact btn-primary"
            disabled={submittingAction || role !== "operator"}
            title={role !== "operator" ? "Requires operator role" : undefined}
          >
            {submittingAction ? "Submitting..." : "Create PENDING_APPROVAL"}
          </button>
          {role !== "operator" && (
            <span className="field-hint">
              Requires operator role (active: {role})
            </span>
          )}
        </form>
      )}

      {banner && (
        <div
          className={`inline-alert inline-alert--inset ${banner.kind === "error" ? "inline-alert--error" : "inline-alert--ok"}`}
          role={banner.kind === "error" ? "alert" : "status"}
        >
          <span className="inline-alert-content">
            {banner.kind === "error" ? (
              <AlertCircle size={15} strokeWidth={2} aria-hidden="true" />
            ) : (
              <CheckCircle2 size={15} strokeWidth={2} aria-hidden="true" />
            )}
            <span>{banner.message}</span>
          </span>
          <button type="button" className="btn btn-compact" onClick={onClearBanner}>
            Dismiss
          </button>
        </div>
      )}

      <div
        id="panel-actions"
        role="tabpanel"
        aria-labelledby="tab-actions"
        hidden={activeTab !== "actions"}
      >
        {activeTab === "actions" && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Action / Resource</th>
                  <th scope="col">State</th>
                  <th scope="col">Amount</th>
                  <th scope="col">Requester / Approver</th>
                  <th scope="col">Attempts</th>
                  <th scope="col">Controls &amp; Trace</th>
                </tr>
              </thead>
              <tbody>
                {actions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty-cell">
                      No action rows in snapshot yet. Run a Chaos Preset or submit a sandbox action.
                    </td>
                  </tr>
                ) : (
                  actions.map((act) => {
                    const isQuarantine = act.state === "NEEDS_RECONCILIATION";
                    const isBusy = busyActionId === act.id;
                    return (
                      <tr key={act.id} className={isQuarantine ? "row-quarantine" : undefined}>
                        <td>
                          <div className="cell-mono cell-mono--strong">{act.action_type}</div>
                          <div className="cell-mono cell-mono--muted">
                            {act.target_resource} · {act.id.slice(0, 8)}
                          </div>
                        </td>
                        <td>
                          <span className={stateBadgeClass(act.state)}>
                            {isQuarantine && (
                              <AlertTriangle size={12} strokeWidth={2} aria-hidden="true" />
                            )}
                            <span>{act.state}</span>
                          </span>
                        </td>
                        <td className="cell-mono">{formatMoney(act.amount_cents, act.currency)}</td>
                        <td className="cell-mono">
                          <div>req: {act.requester_id}</div>
                          <div className="cell-mono--muted">app: {act.approver_id ?? "-"}</div>
                        </td>
                        <td className="cell-mono">{act.attempt_count}</td>
                        <td>
                          <div className="action-controls">
                            {act.state === "PENDING_APPROVAL" && (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-compact btn-primary"
                                  disabled={isBusy || role !== "approver"}
                                  title={
                                    role !== "approver"
                                      ? "Requires approver role"
                                      : act.requester_id === `sandbox-${role}`
                                        ? "Click to test four-eyes RBAC enforcement (403)"
                                        : "Approve action"
                                  }
                                  onClick={() => onApprove(act.id)}
                                >
                                  Approve
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-compact btn-danger"
                                  disabled={isBusy || role !== "approver"}
                                  title={role !== "approver" ? "Requires approver role" : "Reject action"}
                                  onClick={() => onReject(act.id)}
                                >
                                  Reject
                                </button>
                              </>
                            )}

                            {act.state === "NEEDS_RECONCILIATION" && (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-compact btn-primary"
                                  disabled={isBusy || role !== "operator"}
                                  title={role !== "operator" ? "Requires operator role" : "Commit external side effect"}
                                  onClick={() => onReconcile(act.id, "COMMIT_EXTERNAL")}
                                >
                                  Reconcile Commit
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-compact btn-danger"
                                  disabled={isBusy || role !== "operator"}
                                  title={role !== "operator" ? "Requires operator role" : "Abort safely to ROLLED_BACK"}
                                  onClick={() => onReconcile(act.id, "ABORT_SAFE")}
                                >
                                  Reconcile Abort
                                </button>
                              </>
                            )}

                            {act.state === "COMPLETED" && (
                              <button
                                type="button"
                                className="btn btn-compact"
                                disabled={isBusy || role !== "operator"}
                                title={role !== "operator" ? "Requires operator role" : "Execute compensating rollback"}
                                onClick={() => onRollback(act.id)}
                              >
                                <RotateCcw size={12} strokeWidth={1.75} aria-hidden="true" />
                                <span>Rollback</span>
                              </button>
                            )}

                            {act.trace_id && (
                              <button
                                type="button"
                                className="btn btn-compact"
                                onClick={() => onSelectTrace(act.trace_id)}
                                aria-label={`Inspect trace ${act.trace_id}`}
                              >
                                <GitBranch size={12} strokeWidth={1.75} aria-hidden="true" />
                                <span>Trace</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div
        id="panel-outbox"
        role="tabpanel"
        aria-labelledby="tab-outbox"
        hidden={activeTab !== "outbox"}
      >
        {activeTab === "outbox" && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Event ID</th>
                  <th scope="col">Topic</th>
                  <th scope="col">Event Type</th>
                  <th scope="col">Aggregate ID</th>
                  <th scope="col">Status</th>
                  <th scope="col">Attempts</th>
                </tr>
              </thead>
              <tbody>
                {outboxEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty-cell">
                      No transactional outbox events in snapshot.
                    </td>
                  </tr>
                ) : (
                  outboxEvents.map((ev) => (
                    <tr key={ev.id}>
                      <td className="cell-mono">#{ev.id}</td>
                      <td className="cell-mono">{ev.topic}</td>
                      <td className="cell-mono cell-mono--medium">{ev.event_type}</td>
                      <td className="cell-mono">{ev.aggregate_id.slice(0, 12)}</td>
                      <td>
                        <span
                          className={
                            ev.status === "PUBLISHED"
                              ? "badge badge--pass"
                              : ev.status === "DEAD_LETTER"
                                ? "badge badge--fail"
                                : "badge badge--inflight"
                          }
                        >
                          {ev.status}
                        </span>
                      </td>
                      <td className="cell-mono">{ev.attempts}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div
        id="panel-chaos"
        role="tabpanel"
        aria-labelledby="tab-chaos"
        hidden={activeTab !== "chaos"}
      >
        {activeTab === "chaos" && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Run ID</th>
                  <th scope="col">Preset</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Duration</th>
                  <th scope="col">Trace</th>
                </tr>
              </thead>
              <tbody>
                {chaosRuns.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="table-empty-cell">
                      No chaos runs persisted yet.
                    </td>
                  </tr>
                ) : (
                  chaosRuns.map((run) => (
                    <tr key={run.id}>
                      <td className="cell-mono">{run.id.slice(0, 12)}</td>
                      <td className="cell-mono cell-mono--medium">{run.preset}</td>
                      <td>
                        <span className={run.passed ? "badge badge--pass" : "badge badge--fail"}>
                          {run.passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                      <td className="cell-mono">{run.duration_ms} ms</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-compact"
                          onClick={() => onSelectTrace(run.trace_id)}
                        >
                          <GitBranch size={12} strokeWidth={1.75} aria-hidden="true" />
                          <span className="mono">{run.trace_id.slice(0, 12)}</span>
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
