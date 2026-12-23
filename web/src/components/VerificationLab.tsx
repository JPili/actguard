"use client";

import React, { useState } from "react";
import {
  AlertCircle,
  Box,
  CheckCircle2,
  Cpu,
  FileCode2,
  History,
  Play,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type {
  SandboxRole,
  TemporalReplayResponse,
  WasiProbeKind,
  WasiProbeResponse,
} from "@/lib/types";

interface VerificationLabProps {
  role: SandboxRole;
  wasiResult: WasiProbeResponse | null;
  wasiRunning: boolean;
  wasiError: string | null;
  onRunWasiProbe: (probe: WasiProbeKind, path?: string) => void;
  temporalResult: TemporalReplayResponse | null;
  temporalRunning: boolean;
  temporalError: string | null;
  onRunTemporalReplay: (injectNondeterminism: boolean) => void;
  onSwitchToOperator: () => void;
}

type TlaModelVariant = "canonical" | "buggy";

interface TlaInvariantRow {
  readonly name: string;
  readonly kind: "INVARIANT" | "PROPERTY";
  readonly rule: string;
  readonly buggyViolated?: boolean;
}

const TLA_INVARIANTS: readonly TlaInvariantRow[] = [
  {
    name: "TypeOK",
    kind: "INVARIANT",
    rule: "All state, risk, lease_owner, lease_exp, attempt, idem_map, and outbox domains hold",
  },
  {
    name: "InvFourEyesRBAC",
    kind: "INVARIANT",
    rule: "approver[a] # requester[a] and APPROVED/REJECTED actions record a non-null approver",
    buggyViolated: true,
  },
  {
    name: "InvWriteApprovalGate",
    kind: "INVARIANT",
    rule: "WRITE_APPROVAL_REQUIRED never advances past PENDING_APPROVAL without distinct approver",
    buggyViolated: true,
  },
  {
    name: "InvBlockedNeverAdmitted",
    kind: "INVARIANT",
    rule: "BLOCKED tools remain state[a] = NONE",
  },
  {
    name: "InvLeaseFencing",
    kind: "INVARIANT",
    rule: "IN_FLIGHT <=> lease_owner # NULL and attempt >= 1",
  },
  {
    name: "InvIdempotencyUnique",
    kind: "INVARIANT",
    rule: "Distinct idempotency keys map to unique admitted actions",
  },
  {
    name: "InvTerminalOutbox",
    kind: "INVARIANT",
    rule: "COMPLETED, FAILED, REJECTED, ROLLED_BACK always emit an atomic outbox record",
  },
  {
    name: "PropQuarantineNoDirectReclaim",
    kind: "PROPERTY",
    rule: "NEEDS_RECONCILIATION never transitions directly back to IN_FLIGHT or QUEUED",
  },
  {
    name: "PropTerminalIrreversibility",
    kind: "PROPERTY",
    rule: "REJECTED and ROLLED_BACK are strictly absorbing; COMPLETED only reaches ROLLED_BACK",
  },
];

const BUGGY_WITNESS_TRACE: ReadonlyArray<{
  step: number;
  action: string;
  delta: string;
}> = [
  {
    step: 1,
    action: "Init",
    delta: 'state["a1"]="NONE", requester["a1"]="NULL", approver["a1"]="NULL"',
  },
  {
    step: 2,
    action: 'Submit("a1", "k1", "u1", "WRITE_APPROVAL_REQUIRED", FALSE, "w1")',
    delta: 'state["a1"]="PENDING_APPROVAL", requester["a1"]="u1", idem_map["k1"]="a1"',
  },
  {
    step: 3,
    action: 'Approve("a1", "u1")  // u # requester[a] guard omitted in ActGuard_Buggy.tla',
    delta: 'state["a1"]="APPROVED", approver["a1"]="u1"  -> VIOLATES InvFourEyesRBAC',
  },
];

interface FuzzSuiteCard {
  readonly id: string;
  readonly target: string;
  readonly pkg: string;
  readonly file: string;
  readonly seedCount: number;
  readonly fuzzTime: string;
  readonly summary: string;
  readonly invariants: readonly string[];
}

const FUZZ_SUITES: readonly FuzzSuiteCard[] = [
  {
    id: "fuzz-mcp",
    target: "FuzzNormalizeToolName",
    pkg: "./internal/mcp",
    file: "internal/mcp/mcp_fuzz_test.go",
    seedCount: 28,
    fuzzTime: "15s",
    summary:
      "Fuzzes NFKC normalization, zero-width/bidi stripping, path traversal, and risk-tier clamping.",
    invariants: [
      "Zero '/', '\\\\', or '..' in normalized tool names",
      "Zero control bytes (<0x20, 0x7f), ZW/Cf, or combining Mn/Mc/Me runes",
      "ClampRiskTier always returns READ_AUTO, WRITE_APPROVAL_REQUIRED, or BLOCKED",
    ],
  },
  {
    id: "fuzz-stripe",
    target: "FuzzVerifySignature",
    pkg: "./internal/webhook",
    file: "internal/webhook/stripe_fuzz_test.go",
    seedCount: 8,
    fuzzTime: "15s",
    summary:
      "Fuzzes Stripe HMAC-SHA256 parsing, +-300s replay bounds, raw-byte tampering, and wrong secrets.",
    invariants: [
      "Accepts valid HMAC strictly within +-300s (rejects +-301s and ts <= 0)",
      "1-bit raw-body mutation fails verification",
      "Wrong secret fails constant-time MAC check",
    ],
  },
  {
    id: "fuzz-store",
    target: "FuzzMemStoreTransitions",
    pkg: "./internal/store",
    file: "internal/store/store_fuzz_test.go",
    seedCount: 5,
    fuzzTime: "15s",
    summary:
      "Executes arbitrary 64-step sequences across Submit, Approve, Reject, Claim, Reap, Complete, Fail, Reconcile, and Rollback.",
    invariants: [
      "Matches ActGuard.tla: InvFourEyesRBAC, InvLeaseFencing, InvTerminalOutbox",
      "Terminal irreversibility on REJECTED, FAILED, ROLLED_BACK",
      "NEEDS_RECONCILIATION never directly reclaimed to IN_FLIGHT or QUEUED",
    ],
  },
];

export function VerificationLab({
  role,
  wasiResult,
  wasiRunning,
  wasiError,
  onRunWasiProbe,
  temporalResult,
  temporalRunning,
  temporalError,
  onRunTemporalReplay,
  onSwitchToOperator,
}: VerificationLabProps) {
  const [probePath, setProbePath] = useState("/etc/passwd");
  const [injectNonDet, setInjectNonDet] = useState(false);
  const [tlaVariant, setTlaVariant] = useState<TlaModelVariant>("canonical");

  return (
    <>
      <section className="sheet-panel" aria-labelledby="runtime-probes-heading">
        <div className="sheet-header">
          <div>
            <h2 id="runtime-probes-heading" className="sheet-heading">
              <Box size={16} strokeWidth={2} aria-hidden="true" />
              <span>Pure-Go WASI Sandbox &amp; Temporal Replay Verifier</span>
            </h2>
            <p className="sheet-subtitle">
              Live wazero WASI preopen/fuel containment and synchronous Temporal SDK WorkflowReplayer checks.
            </p>
          </div>
          <div className="telemetry-inline">
            <span>
              Required role: <strong>operator</strong>
            </span>
          </div>
        </div>

        <div className="sheet-body">
          <div className="lab-grid">
            <div className="lab-card" data-testid="wasi-sandbox-card">
              <div className="lab-card-header">
                <div>
                  <h3 className="lab-card-title">
                    <Cpu size={14} strokeWidth={2} aria-hidden="true" />
                    <span>wazero WASI Sandbox</span>
                  </h3>
                  <p className="lab-card-desc">
                    Zero preopened host directories; pure-Go interpreter with 2-page (128 KiB) cap.
                  </p>
                </div>
                {wasiResult && (
                  <span
                    className={
                      wasiResult.escaped
                        ? "badge badge--fail"
                        : wasiResult.status === "blocked"
                          ? "badge badge--pass"
                          : "badge badge--ready"
                    }
                  >
                    {wasiResult.status.toUpperCase()} · {wasiResult.runtime}
                  </span>
                )}
              </div>

              <div className="lab-controls-row">
                <div className="field-group lab-path-group">
                  <label htmlFor="wasi-probe-path" className="field-label">
                    Target Host Path
                  </label>
                  <input
                    id="wasi-probe-path"
                    type="text"
                    className="field-input"
                    value={probePath}
                    onChange={(e) => setProbePath(e.target.value)}
                    placeholder="/etc/passwd"
                  />
                </div>
                <button
                  type="button"
                  className="btn btn-compact btn-primary"
                  disabled={wasiRunning}
                  onClick={() => onRunWasiProbe("deny_host_fs", probePath)}
                >
                  <Play size={12} strokeWidth={2} aria-hidden="true" />
                  <span>{wasiRunning ? "Probing..." : "Probe Deny Host FS"}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-compact"
                  disabled={wasiRunning}
                  onClick={() => onRunWasiProbe("compute_fuel")}
                >
                  <Cpu size={12} strokeWidth={2} aria-hidden="true" />
                  <span>Probe Fuel Cap</span>
                </button>
              </div>

              {wasiError && (
                <div className="inline-alert inline-alert--error" role="alert">
                  <span className="inline-alert-content">
                    {role !== "operator" ? (
                      <ShieldAlert size={15} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <AlertCircle size={15} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>{wasiError}</span>
                  </span>
                  {role !== "operator" && (
                    <button
                      type="button"
                      className="btn btn-compact btn-primary"
                      onClick={onSwitchToOperator}
                    >
                      Switch to operator
                    </button>
                  )}
                </div>
              )}

              {wasiResult && (
                <dl className="attr-grid">
                  <dt className="attr-key">status</dt>
                  <dd className="attr-val">{wasiResult.status}</dd>
                  <dt className="attr-key">escaped</dt>
                  <dd className="attr-val">{String(wasiResult.escaped)}</dd>
                  <dt className="attr-key">exit_code</dt>
                  <dd className="attr-val">{wasiResult.exit_code}</dd>
                  <dt className="attr-key">fuel_used</dt>
                  <dd className="attr-val">{wasiResult.fuel_used}</dd>
                  <dt className="attr-key">runtime</dt>
                  <dd className="attr-val">{wasiResult.runtime}</dd>
                </dl>
              )}
            </div>

            <div className="lab-card" data-testid="temporal-replay-card">
              <div className="lab-card-header">
                <div>
                  <h3 className="lab-card-title">
                    <History size={14} strokeWidth={2} aria-hidden="true" />
                    <span>Temporal WorkflowReplayer</span>
                  </h3>
                  <p className="lab-card-desc">
                    In-process testsuite + WorkflowReplayer verifying deterministic history vs mutation.
                  </p>
                </div>
                {temporalResult && (
                  <span
                    className={
                      temporalResult.replayed ? "badge badge--pass" : "badge badge--fail"
                    }
                  >
                    {temporalResult.nondeterministic_error
                      ? "NONDETERMINISTIC CAUGHT"
                      : temporalResult.replayed
                        ? "REPLAY PASS"
                        : "REPLAY FAIL"}
                  </span>
                )}
              </div>

              <div className="lab-controls-row">
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={injectNonDet}
                    onChange={(e) => setInjectNonDet(e.target.checked)}
                  />
                  <span>Inject NonDeterministicError mutation</span>
                </label>

                <button
                  type="button"
                  className="btn btn-compact btn-primary"
                  disabled={temporalRunning}
                  onClick={() => onRunTemporalReplay(injectNonDet)}
                >
                  <Play size={12} strokeWidth={2} aria-hidden="true" />
                  <span>{temporalRunning ? "Replaying..." : "Run Temporal Replay"}</span>
                </button>
              </div>

              {temporalError && (
                <div className="inline-alert inline-alert--error" role="alert">
                  <span className="inline-alert-content">
                    <AlertCircle size={15} strokeWidth={2} aria-hidden="true" />
                    <span>{temporalError}</span>
                  </span>
                  {role !== "operator" && (
                    <button
                      type="button"
                      className="btn btn-compact btn-primary"
                      onClick={onSwitchToOperator}
                    >
                      Switch to operator
                    </button>
                  )}
                </div>
              )}

              {temporalResult && (
                <dl className="attr-grid">
                  <dt className="attr-key">replayed</dt>
                  <dd className="attr-val">{String(temporalResult.replayed)}</dd>
                  <dt className="attr-key">nondeterministic_error</dt>
                  <dd className="attr-val">{String(temporalResult.nondeterministic_error)}</dd>
                  <dt className="attr-key">events_replayed</dt>
                  <dd className="attr-val">{temporalResult.events_replayed}</dd>
                  <dt className="attr-key">sdk</dt>
                  <dd className="attr-val">{temporalResult.sdk}</dd>
                  {temporalResult.error && (
                    <>
                      <dt className="attr-key">error</dt>
                      <dd className="attr-val attr-val--redacted">{temporalResult.error}</dd>
                    </>
                  )}
                </dl>
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="sheet-panel" aria-labelledby="formal-fuzz-heading">
        <div className="sheet-header">
          <div>
            <h2 id="formal-fuzz-heading" className="sheet-heading">
              <FileCode2 size={16} strokeWidth={2} aria-hidden="true" />
              <span>Formal Verification (TLA+ / TLC) &amp; Go Fuzz Suites</span>
            </h2>
            <p className="sheet-subtitle">
              Machine-checked ActGuard.tla invariants, ActGuard_Buggy.tla InvFourEyesRBAC mutation witness, and 3 native Go fuzzers.
            </p>
          </div>

          <div className="tab-bar" role="group" aria-label="TLA+ model variant">
            <button
              type="button"
              className="tab-btn"
              aria-pressed={tlaVariant === "canonical"}
              onClick={() => setTlaVariant("canonical")}
            >
              ActGuard.tla (Canonical)
            </button>
            <button
              type="button"
              className="tab-btn"
              aria-pressed={tlaVariant === "buggy"}
              onClick={() => setTlaVariant("buggy")}
            >
              ActGuard_Buggy.tla (Mutation)
            </button>
          </div>
        </div>

        <div className="sheet-body sheet-body--flush">
          {tlaVariant === "buggy" && (
            <div className="tla-witness-box" data-testid="tla-buggy-witness">
              <div className="inline-alert inline-alert--error" role="status">
                <span className="inline-alert-content">
                  <XCircle size={15} strokeWidth={2} aria-hidden="true" />
                  <span>
                    <strong>TLC Mutation Catch:</strong> Removing{" "}
                    <code className="mono">u # requester[a]</code> from{" "}
                    <code className="mono">Approve(a, u)</code> violates{" "}
                    <code className="mono">InvFourEyesRBAC</code> and{" "}
                    <code className="mono">InvWriteApprovalGate</code> in 3 states.
                  </span>
                </span>
              </div>

              <div className="tla-trace">
                {BUGGY_WITNESS_TRACE.map((item) => (
                  <div key={item.step} className="tla-trace-row">
                    <span className="badge badge--ready">State {item.step}</span>
                    <code className="cell-mono cell-mono--strong">{item.action}</code>
                    <span className="cell-mono cell-mono--muted">{item.delta}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Specification Check</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Formal Property</th>
                  <th scope="col">TLC Result ({tlaVariant === "canonical" ? "ActGuard.tla" : "ActGuard_Buggy.tla"})</th>
                </tr>
              </thead>
              <tbody>
                {TLA_INVARIANTS.map((inv) => {
                  const violated = tlaVariant === "buggy" && Boolean(inv.buggyViolated);
                  return (
                    <tr key={inv.name} className={violated ? "row-quarantine" : undefined}>
                      <td className="cell-mono cell-mono--medium">{inv.name}</td>
                      <td className="cell-mono">{inv.kind}</td>
                      <td>{inv.rule}</td>
                      <td>
                        <span className={violated ? "badge badge--fail" : "badge badge--pass"}>
                          {violated ? (
                            <XCircle size={12} strokeWidth={2} aria-hidden="true" />
                          ) : (
                            <CheckCircle2 size={12} strokeWidth={2} aria-hidden="true" />
                          )}
                          <span>{violated ? "VIOLATED" : "VERIFIED"}</span>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="fuzz-grid" aria-label="Go native fuzz suites">
            {FUZZ_SUITES.map((fz) => (
              <div key={fz.id} className="fuzz-card" data-testid={fz.id}>
                <div className="lab-card-header">
                  <div>
                    <div className="cell-mono cell-mono--strong">{fz.target}</div>
                    <div className="cell-mono cell-mono--muted">{fz.file}</div>
                  </div>
                  <span className="badge badge--pass">
                    <ShieldCheck size={12} strokeWidth={2} aria-hidden="true" />
                    <span>{fz.seedCount} seeds · {fz.fuzzTime}</span>
                  </span>
                </div>
                <p className="lab-card-desc">{fz.summary}</p>
                <ul className="fuzz-list">
                  {fz.invariants.map((inv) => (
                    <li key={inv}>{inv}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
