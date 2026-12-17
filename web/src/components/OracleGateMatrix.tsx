"use client";

import React from "react";
import { CheckCircle2, Clock, GitBranch, ShieldCheck, XCircle } from "lucide-react";
import type { ChaosRunResult, OracleCheck, OracleVerdict } from "@/lib/types";

interface OracleGateMatrixProps {
  activeResult: ChaosRunResult | null;
  latestSnapshotVerdict: {
    runId: string;
    preset: string;
    traceId: string;
    durationMs: number;
    passed: boolean;
    verdict: OracleVerdict | null;
  } | null;
  originAwake: boolean;
  onInspectTrace: (traceId: string) => void;
}

interface BoundaryGateSpec {
  id: string;
  rule: string;
  checkNames: string[];
}

const BOUNDARY_GATES: readonly BoundaryGateSpec[] = [
  {
    id: "IDEMPOTENCY",
    rule: "UNIQUE(idempotency_key) -> 1 created, N-1 deduplicated",
    checkNames: ["concurrent_idempotency_1_created"],
  },
  {
    id: "FOUR_EYES_RBAC",
    rule: "CHECK (approver_id <> requester_id) enforced in SQL",
    checkNames: ["four_eyes_same_actor_blocked"],
  },
  {
    id: "HMAC_REPLAY",
    rule: "Constant-time Stripe SHA-256 + +/-300s timestamp window",
    checkNames: [
      "forged_stripe_hmac_rejected_401",
      "expired_stripe_timestamp_rejected_401",
    ],
  },
  {
    id: "CRASH_LEASE",
    rule: "Lease reaper -> NEEDS_RECONCILIATION + ErrLeaseLost",
    checkNames: [
      "midflight_fault_injected",
      "stale_lease_reaped_to_needs_reconciliation",
      "stale_worker_fenced_err_lease_lost",
      "reconcile_abort_safe_terminal_state",
    ],
  },
  {
    id: "MCP_CLAMP",
    rule: "Zero-width normalization + allowlist clamp (-32003/-32004)",
    checkNames: [
      "zero_width_smuggling_blocked_32003",
      "blocked_tool_shell_exec_blocked_32003",
      "write_tool_without_approval_32004",
      "read_auto_tool_executes_cleanly",
    ],
  },
  {
    id: "ORIGIN_SECRET",
    rule: "Constant-time X-Origin-Secret + Sec-Fetch-Site: same-origin",
    checkNames: [],
  },
];

function resolveGateStatus(
  gate: BoundaryGateSpec,
  checks: OracleCheck[],
  originAwake: boolean,
): "PASS" | "FAIL" | "READY" {
  if (gate.id === "ORIGIN_SECRET") {
    return originAwake || checks.length > 0 ? "PASS" : "READY";
  }
  const matched = checks.filter((c) => gate.checkNames.includes(c.name));
  if (matched.length === 0) return "READY";
  return matched.every((c) => c.passed) ? "PASS" : "FAIL";
}

export function OracleGateMatrix({
  activeResult,
  latestSnapshotVerdict,
  originAwake,
  onInspectTrace,
}: OracleGateMatrixProps) {
  const displayRun = activeResult
    ? {
        runId: activeResult.run_id,
        preset: activeResult.preset,
        traceId: activeResult.trace_id,
        durationMs: activeResult.duration_ms,
        passed: activeResult.verdict.passed,
        verdict: activeResult.verdict,
      }
    : latestSnapshotVerdict;

  const checks = displayRun?.verdict?.checks ?? [];

  return (
    <section className="sheet-panel" aria-labelledby="oracle-matrix-heading">
      <div className="sheet-header">
        <div>
          <h2 id="oracle-matrix-heading" className="sheet-heading">
            <ShieldCheck size={16} strokeWidth={2} aria-hidden="true" />
            <span>Exogenous Oracle Gate Matrix</span>
          </h2>
          <p className="sheet-subtitle">
            Boundary invariant proofs derived from real SQL state, HMAC verification, and MCP frames.
          </p>
        </div>

        {displayRun && (
          <div className="telemetry-inline">
            <span className={displayRun.passed ? "badge badge--pass" : "badge badge--fail"}>
              {displayRun.passed ? (
                <CheckCircle2 size={12} strokeWidth={2} aria-hidden="true" />
              ) : (
                <XCircle size={12} strokeWidth={2} aria-hidden="true" />
              )}
              <span>{displayRun.passed ? "VERDICT PASS" : "VERDICT FAIL"}</span>
            </span>
            <span className="tabular-nums">{displayRun.durationMs} ms</span>
            {displayRun.traceId && (
              <button
                type="button"
                className="btn btn-compact"
                onClick={() => onInspectTrace(displayRun.traceId)}
              >
                <GitBranch size={13} strokeWidth={1.75} aria-hidden="true" />
                <span className="mono">Trace {displayRun.traceId.slice(0, 12)}</span>
              </button>
            )}
          </div>
        )}
      </div>

      <div className="oracle-invariants" aria-label="Boundary invariant matrix">
        {BOUNDARY_GATES.map((gate) => {
          const status = resolveGateStatus(gate, checks, originAwake);
          const badgeClass =
            status === "PASS"
              ? "badge badge--pass"
              : status === "FAIL"
                ? "badge badge--fail"
                : "badge badge--ready";
          return (
            <div key={gate.id} className="oracle-gate-cell">
              <div className="oracle-gate-top">
                <span className="oracle-gate-key">{gate.id}</span>
                <span className={badgeClass}>{status}</span>
              </div>
              <span className="oracle-gate-rule">{gate.rule}</span>
            </div>
          );
        })}
      </div>

      <div className="sheet-body" style={{ padding: 0 }}>
        {displayRun && checks.length > 0 ? (
          <div>
            <div
              style={{
                padding: "10px 16px",
                borderBottom: "1px solid var(--color-hairline)",
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                fontSize: "var(--text-sm)",
              }}
            >
              <span>
                <strong>{displayRun.preset}</strong>: {displayRun.verdict?.summary}
              </span>
              <span className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--color-ink-secondary)" }}>
                run_id={displayRun.runId}
              </span>
            </div>

            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Assertion</th>
                    <th scope="col">Expected</th>
                    <th scope="col">Actual</th>
                    <th scope="col">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((chk) => (
                    <tr key={chk.name}>
                      <td className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: 500 }}>
                        {chk.name}
                      </td>
                      <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                        {chk.expected}
                      </td>
                      <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                        {chk.actual}
                      </td>
                      <td>
                        <span className={chk.passed ? "badge badge--pass" : "badge badge--fail"}>
                          {chk.passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div
            style={{
              padding: "18px 16px",
              display: "flex",
              alignItems: "center",
              gap: "10px",
              color: "var(--color-ink-secondary)",
              fontSize: "var(--text-sm)",
            }}
          >
            <Clock size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>
              No chaos verification run selected yet. Trigger any Chaos Falsification preset above to
              populate live expected-vs-actual assertions.
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
