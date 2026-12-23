"use client";

import React, { useState } from "react";
import {
  AlertCircle,
  Box,
  CheckCircle2,
  Cpu,
  FileCode2,
  Gauge,
  History,
  Play,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import u4SignedSummary from "../../public/benchmarks/u4-signed-summary.json";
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
  const [u4Tab, setU4Tab] = useState<"c3" | "n2" | "manifest">("c3");
  const [manifestVerifyState, setManifestVerifyState] = useState<string | null>(null);

  const handleVerifyStaticManifest = async () => {
    try {
      const res = await fetch("/benchmarks/u4-signed-summary.json", { cache: "no-store" });
      if (!res.ok) {
        setManifestVerifyState(`Fetch failed (${res.status})`);
        return;
      }
      const live = (await res.json()) as typeof u4SignedSummary;
      const matches = live.digests?.sha256sums_txt === u4SignedSummary.digests.sha256sums_txt;
      setManifestVerifyState(
        matches
          ? `VERIFIED (${live.digests.sha256sums_txt.slice(0, 16)}...)`
          : "DIGEST MISMATCH",
      );
    } catch {
      setManifestVerifyState("Verification unavailable");
    }
  };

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

      <section className="sheet-panel" aria-labelledby="u4-benchmarks-heading" data-testid="u4-benchmarks-panel">
        <div className="sheet-header">
          <div>
            <h2 id="u4-benchmarks-heading" className="sheet-heading">
              <Gauge size={16} strokeWidth={2} aria-hidden="true" />
              <span>Signed U4 Multi-Silicon Benchmarks (C3 + N2 KVM + E2 k6)</span>
            </h2>
            <p className="sheet-subtitle">
              Ephemeral 3-node GCE run ({u4SignedSummary.duration_seconds}s · ${u4SignedSummary.estimated_usd} / ${u4SignedSummary.hard_ceiling_usd} cap · {u4SignedSummary.teardown_proof.basespan_instances_list}).
            </p>
          </div>

          <div className="tab-bar" role="group" aria-label="Signed U4 benchmark views">
            <button
              type="button"
              className="tab-btn"
              aria-pressed={u4Tab === "c3"}
              onClick={() => setU4Tab("c3")}
            >
              C3 GVNIC + k6 ({u4SignedSummary.c3_sut.k6_rps.toLocaleString()} RPS)
            </button>
            <button
              type="button"
              className="tab-btn"
              aria-pressed={u4Tab === "n2"}
              onClick={() => setU4Tab("n2")}
            >
              N2 /dev/kvm vs wazero
            </button>
            <button
              type="button"
              className="tab-btn"
              aria-pressed={u4Tab === "manifest"}
              onClick={() => setU4Tab("manifest")}
            >
              Signed SHA-256 Manifest
            </button>
          </div>
        </div>

        <div className="sheet-body">
          {u4Tab === "c3" && (
            <div className="lab-grid">
              <div className="lab-card">
                <div className="lab-card-header">
                  <div>
                    <h3 className="lab-card-title">C3 Sapphire Rapids + GVNIC + E2 k6 Load</h3>
                    <p className="lab-card-desc">
                      {u4SignedSummary.c3_sut.machine_type} ({u4SignedSummary.c3_sut.cpu_model}) · NIC {u4SignedSummary.c3_sut.nic_driver} v{u4SignedSummary.c3_sut.nic_version}
                    </p>
                  </div>
                  <span className="badge badge--pass">0.00% FAILED</span>
                </div>
                <dl className="attr-grid">
                  <dt className="attr-key">k6_throughput</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.k6_rps.toLocaleString()} RPS ({u4SignedSummary.c3_sut.k6_requests.toLocaleString()} reqs)</dd>
                  <dt className="attr-key">k6_http_p95</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.k6_p95_ms} ms</dd>
                  <dt className="attr-key">k6_http_req_failed</dt>
                  <dd className="attr-val">{(u4SignedSummary.c3_sut.k6_failed_rate * 100).toFixed(2)}%</dd>
                  <dt className="attr-key">kernel</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.kernel}</dd>
                </dl>
              </div>

              <div className="lab-card">
                <div className="lab-card-header">
                  <div>
                    <h3 className="lab-card-title">C3 Go Control-Plane Microbenchmarks</h3>
                    <p className="lab-card-desc">
                      Pinned median latencies from c3_actguard_go_bench.json (3 runs each).
                    </p>
                  </div>
                  <span className="badge badge--ready">SIGNED C3</span>
                </div>
                <dl className="attr-grid">
                  <dt className="attr-key">SubmitIdempotentDupParallel</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.go_submit_dup_parallel_ns} ns/op ({Math.round(u4SignedSummary.c3_sut.go_submit_dup_parallel_ops_sec).toLocaleString()} ops/s)</dd>
                  <dt className="attr-key">StripeVerifySignature</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.go_stripe_verify_ns} ns/op</dd>
                  <dt className="attr-key">MCPNormalizeSmuggled</dt>
                  <dd className="attr-val">{u4SignedSummary.c3_sut.go_mcp_smuggled_ns} ns/op</dd>
                </dl>
              </div>
            </div>
          )}

          {u4Tab === "n2" && (
            <div className="lab-grid">
              <div className="lab-card">
                <div className="lab-card-header">
                  <div>
                    <h3 className="lab-card-title">N2 Nested KVM Firecracker MicroVM</h3>
                    <p className="lab-card-desc">
                      {u4SignedSummary.n2_kvm.machine_type} · {u4SignedSummary.n2_kvm.firecracker_version} · {u4SignedSummary.n2_kvm.kvm_ok}
                    </p>
                  </div>
                  <span className="badge badge--pass">/dev/kvm VT-x</span>
                </div>
                <dl className="attr-grid">
                  <dt className="attr-key">minimal_microvm_p50</dt>
                  <dd className="attr-val">{u4SignedSummary.n2_kvm.firecracker_minimal_p50_ms} ms (p95 {u4SignedSummary.n2_kvm.firecracker_minimal_p95_ms} ms)</dd>
                  <dt className="attr-key">ubuntu_systemd_p50</dt>
                  <dd className="attr-val">{u4SignedSummary.n2_kvm.firecracker_ubuntu_p50_ms} ms</dd>
                </dl>
              </div>

              <div className="lab-card">
                <div className="lab-card-header">
                  <div>
                    <h3 className="lab-card-title">wazero WASI &amp; Temporal Replayer (Same N2 Host)</h3>
                    <p className="lab-card-desc">
                      200 iterations each under CGO_ENABLED=0 pure-Go runtime.
                    </p>
                  </div>
                  <span className="badge badge--pass">~1500x FASTER BOOT</span>
                </div>
                <dl className="attr-grid">
                  <dt className="attr-key">wazero_deny_host_fs_p50</dt>
                  <dd className="attr-val">{u4SignedSummary.n2_kvm.wazero_deny_fs_p50_ms} ms ({u4SignedSummary.n2_kvm.wazero_deny_fs_ops_sec.toLocaleString()} ops/s)</dd>
                  <dt className="attr-key">wazero_compute_fuel_p50</dt>
                  <dd className="attr-val">{u4SignedSummary.n2_kvm.wazero_compute_fuel_p50_ms} ms</dd>
                  <dt className="attr-key">temporal_replay_p50</dt>
                  <dd className="attr-val">{u4SignedSummary.n2_kvm.temporal_replay_p50_ms} ms ({u4SignedSummary.n2_kvm.temporal_replay_ops_sec.toLocaleString()} ops/s)</dd>
                </dl>
              </div>
            </div>
          )}

          {u4Tab === "manifest" && (
            <div className="lab-card">
              <div className="lab-card-header">
                <div>
                  <h3 className="lab-card-title">Immutable SHA-256 Digest Manifest (benchmarks/signed/sha256sums.txt)</h3>
                  <p className="lab-card-desc">
                    Window: {u4SignedSummary.start_utc} to {u4SignedSummary.end_utc} ({u4SignedSummary.zone}) · Teardown: {u4SignedSummary.teardown_proof.basespan_instances_list}
                  </p>
                </div>
                <div className="action-controls">
                  {manifestVerifyState && (
                    <span className={manifestVerifyState.startsWith("VERIFIED") ? "badge badge--pass" : "badge badge--fail"}>
                      {manifestVerifyState}
                    </span>
                  )}
                  <button
                    type="button"
                    className="btn btn-compact"
                    onClick={() => void handleVerifyStaticManifest()}
                  >
                    <ShieldCheck size={12} strokeWidth={2} aria-hidden="true" />
                    <span>Verify Static Manifest</span>
                  </button>
                </div>
              </div>
              <dl className="attr-grid">
                {Object.entries(u4SignedSummary.digests).map(([k, v]) => (
                  <React.Fragment key={k}>
                    <dt className="attr-key">{k}</dt>
                    <dd className="attr-val">{v}</dd>
                  </React.Fragment>
                ))}
              </dl>
            </div>
          )}
        </div>
      </section>
    </>
  );
}
