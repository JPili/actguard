"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertCircle } from "lucide-react";
import {
  ApiRequestError,
  approveAction,
  fetchHealth,
  fetchSnapshot,
  fetchTraceSpans,
  parseVerdict,
  pollHealthUntilAwake,
  reconcileAction,
  rejectAction,
  rollbackAction,
  runChaosPreset,
  runTemporalReplay,
  runWasiProbe,
  submitSandboxAction,
} from "@/lib/api";
import type {
  ChaosPreset,
  ChaosRunResult,
  DemoRuntimeMode,
  EdgeCacheStatus,
  HealthResponse,
  OtelSpanRecord,
  SandboxRole,
  SnapshotPayload,
  TemporalReplayResponse,
  WarmupProgressState,
  WasiProbeKind,
  WasiProbeResponse,
} from "@/lib/types";
import { ControlBar } from "./ControlBar";
import { SuiteNavStrip } from "./SuiteNavStrip";
import { ChaosPresetBar } from "./ChaosPresetBar";
import { OracleGateMatrix } from "./OracleGateMatrix";
import { LedgerTabs } from "./LedgerTabs";
import { TraceWaterfall } from "./TraceWaterfall";
import { VerificationLab } from "./VerificationLab";
import { QuickstartStrip } from "./QuickstartStrip";

const EMPTY_SNAPSHOT: SnapshotPayload = {
  actions: [],
  outbox_events: [],
  otel_spans: [],
  chaos_runs: [],
  metrics: {
    total_actions: 0,
    in_flight: 0,
    needs_reconciliation: 0,
    completed: 0,
    rejected: 0,
  },
  generated_at: "",
};

const IDLE_WARMUP: WarmupProgressState = {
  active: false,
  attempt: 0,
  retryAfterMs: 3000,
  targetLabel: "",
  elapsedMs: 0,
};

export function ActGuardConsole() {
  const [role, setRole] = useState<SandboxRole>("operator");
  const [snapshot, setSnapshot] = useState<SnapshotPayload>(EMPTY_SNAPSHOT);
  const [cacheStatus, setCacheStatus] = useState<EdgeCacheStatus>("LOCAL");
  const [demoRuntime, setDemoRuntime] = useState<DemoRuntimeMode>("live-origin");
  const [fallbackReason, setFallbackReason] = useState<string | null>(null);
  const [snapshotLoading, setSnapshotLoading] = useState<boolean>(true);
  const [snapshotError, setSnapshotError] = useState<string | null>(null);

  const [originHealth, setOriginHealth] = useState<HealthResponse | null>(null);
  const [originChecking, setOriginChecking] = useState<boolean>(false);

  const [activePreset, setActivePreset] = useState<ChaosPreset | null>(null);
  const [chaosRunning, setChaosRunning] = useState<boolean>(false);
  const [chaosError, setChaosError] = useState<string | null>(null);
  const [activeChaosResult, setActiveChaosResult] = useState<ChaosRunResult | null>(null);

  const [warmup, setWarmup] = useState<WarmupProgressState>(IDLE_WARMUP);
  const warmupAbortRef = useRef<AbortController | null>(null);

  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [submittingAction, setSubmittingAction] = useState<boolean>(false);
  const [ledgerBanner, setLedgerBanner] = useState<{ kind: "error" | "ok"; message: string } | null>(
    null,
  );

  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [fetchedSpans, setFetchedSpans] = useState<OtelSpanRecord[]>([]);
  const [loadingTrace, setLoadingTrace] = useState<boolean>(false);

  const [copiedLabel, setCopiedLabel] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState<string>("");
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [wasiResult, setWasiResult] = useState<WasiProbeResponse | null>(null);
  const [wasiRunning, setWasiRunning] = useState<boolean>(false);
  const [wasiError, setWasiError] = useState<string | null>(null);

  const [temporalResult, setTemporalResult] = useState<TemporalReplayResponse | null>(null);
  const [temporalRunning, setTemporalRunning] = useState<boolean>(false);
  const [temporalError, setTemporalError] = useState<string | null>(null);

  const handleRuntimeHeader = useCallback(
    (mode: DemoRuntimeMode | null, reason: string | null) => {
      if (mode) {
        setDemoRuntime(mode);
      }
      if (reason !== null) {
        setFallbackReason(reason);
      } else if (mode === "live-origin") {
        setFallbackReason(null);
      }
    },
    [],
  );

  const loadSnapshot = useCallback(
    async (activeRole: SandboxRole) => {
      setSnapshotLoading(true);
      try {
        const {
          snapshot: data,
          cacheStatus: status,
          demoRuntime: runtime,
          fallbackReason: reason,
        } = await fetchSnapshot(activeRole);
        setSnapshot({
          actions: data.actions ?? [],
          outbox_events: data.outbox_events ?? [],
          otel_spans: data.otel_spans ?? [],
          chaos_runs: data.chaos_runs ?? [],
          metrics: data.metrics ?? EMPTY_SNAPSHOT.metrics,
          generated_at: data.generated_at ?? "",
        });
        setCacheStatus(status);
        handleRuntimeHeader(runtime, reason);
        setSnapshotError(null);
      } catch (err) {
        const msg =
          err instanceof Error ? err.message : "Failed to load /api/snapshot";
        setSnapshotError(msg);
      } finally {
        setSnapshotLoading(false);
      }
    },
    [handleRuntimeHeader],
  );

  // Passive initial load: ONLY calls GET /api/snapshot, never /healthz.
  useEffect(() => {
    void loadSnapshot("operator");
    return () => {
      warmupAbortRef.current?.abort();
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [loadSnapshot]);

  const handleRoleChange = useCallback((nextRole: SandboxRole) => {
    setRole(nextRole);
    setChaosError(null);
    setLiveAnnouncement(`Sandbox role switched to ${nextRole} (actor sandbox-${nextRole}).`);
  }, []);

  const handleCopy = useCallback(async (command: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
      }
    } catch {
      // Clipboard API may be restricted in headless contexts; still provide visual feedback.
    }
    setCopiedLabel(label);
    setLiveAnnouncement(`Copied command: ${command}`);
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = setTimeout(() => {
      setCopiedLabel((curr) => (curr === label ? null : curr));
    }, 2000);
  }, []);

  const beginAbortController = () => {
    warmupAbortRef.current?.abort();
    const ctrl = new AbortController();
    warmupAbortRef.current = ctrl;
    return ctrl;
  };

  const handleCancelWarmup = useCallback(() => {
    warmupAbortRef.current?.abort();
    setWarmup(IDLE_WARMUP);
    setChaosRunning(false);
    setOriginChecking(false);
    setLiveAnnouncement("Origin warm-up cancelled.");
  }, []);

  const handleWakeOrigin = useCallback(async () => {
    setOriginChecking(true);
    setChaosError(null);
    const ctrl = beginAbortController();
    try {
      const { httpStatus, data, demoRuntime: runtime, fallbackReason: reason } =
        await fetchHealth(role);
      handleRuntimeHeader(runtime, reason);
      if (httpStatus === 200 && data.status === "ok") {
        setOriginHealth(data);
        if (!runtime) {
          setDemoRuntime("live-origin");
          setFallbackReason(null);
        }
        setLiveAnnouncement("Control plane origin is awake.");
      } else if (httpStatus === 202) {
        setDemoRuntime("warming-up");
        const ready = await pollHealthUntilAwake({
          role,
          initialRetryMs: data.retry_after_ms ?? 3000,
          targetLabel: "healthz",
          signal: ctrl.signal,
          onProgress: setWarmup,
        });
        setOriginHealth(ready);
        setDemoRuntime("live-origin");
        setFallbackReason(null);
        setLiveAnnouncement("Control plane origin woke up and passed /healthz.");
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === "AbortError")) {
        setChaosError(err instanceof Error ? err.message : "Failed to probe /healthz");
      }
    } finally {
      setOriginChecking(false);
      setWarmup(IDLE_WARMUP);
    }
  }, [role, handleRuntimeHeader]);

  const handleRunWasiProbe = useCallback(
    async (probe: WasiProbeKind, path?: string) => {
      setWasiRunning(true);
      setWasiError(null);
      const ctrl = beginAbortController();
      try {
        const res = await runWasiProbe({
          probe,
          path,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
          onRuntimeHeader: handleRuntimeHeader,
        });
        setWasiResult(res);
        setLiveAnnouncement(
          `WASI probe ${probe} completed: ${res.status} (${res.runtime}).`,
        );
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setWasiError(err instanceof Error ? err.message : "WASI probe failed");
        }
      } finally {
        setWasiRunning(false);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, handleRuntimeHeader],
  );

  const handleRunTemporalReplay = useCallback(
    async (injectNondeterminism: boolean) => {
      setTemporalRunning(true);
      setTemporalError(null);
      const ctrl = beginAbortController();
      try {
        const res = await runTemporalReplay({
          injectNondeterminism,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
          onRuntimeHeader: handleRuntimeHeader,
        });
        setTemporalResult(res);
        setLiveAnnouncement(
          res.nondeterministic_error
            ? "Temporal replay caught injected NonDeterministicError."
            : `Temporal replay succeeded (${res.events_replayed} events).`,
        );
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setTemporalError(err instanceof Error ? err.message : "Temporal replay failed");
        }
      } finally {
        setTemporalRunning(false);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, handleRuntimeHeader],
  );

  const handleRunChaos = useCallback(
    async (preset: ChaosPreset) => {
      setActivePreset(preset);
      setChaosRunning(true);
      setChaosError(null);
      const ctrl = beginAbortController();

      try {
        const result = await runChaosPreset({
          preset,
          concurrency: 20,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
          onRuntimeHeader: handleRuntimeHeader,
        });
        setActiveChaosResult(result);
        setOriginHealth((prev) => prev ?? { status: "ok" });
        if (result.trace_id) {
          setSelectedTraceId(result.trace_id);
        }
        setLiveAnnouncement(
          `Chaos preset ${preset} finished: ${result.verdict.passed ? "VERDICT PASS" : "VERDICT FAIL"}.`,
        );
        await loadSnapshot(role);
        if (result.trace_id) {
          try {
            const traceRes = await fetchTraceSpans({
              traceId: result.trace_id,
              role,
              signal: ctrl.signal,
              onWarmupProgress: setWarmup,
            });
            if (traceRes.spans && traceRes.spans.length > 0) {
              setFetchedSpans(traceRes.spans);
            }
          } catch {
            // Snapshot spans remain available as fallback.
          }
        }
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setChaosError(err instanceof Error ? err.message : "Chaos execution failed");
        }
      } finally {
        setChaosRunning(false);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const handleInspectTrace = useCallback(
    async (traceId: string) => {
      setSelectedTraceId(traceId);
      const el = document.getElementById("trace-waterfall");
      const prefersReducedMotion =
        typeof window !== "undefined" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      el?.scrollIntoView({
        behavior: prefersReducedMotion ? "auto" : "smooth",
        block: "nearest",
      });
      setLoadingTrace(true);
      const ctrl = beginAbortController();
      try {
        const res = await fetchTraceSpans({
          traceId,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        if (res.spans && res.spans.length > 0) {
          setFetchedSpans(res.spans);
        }
      } catch {
        // Use snapshot spans when /api/traces is unavailable or sleeping.
      } finally {
        setLoadingTrace(false);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role],
  );

  const handleApprove = useCallback(
    async (actionId: string) => {
      setBusyActionId(actionId);
      setLedgerBanner(null);
      const ctrl = beginAbortController();
      try {
        const res = await approveAction({
          actionId,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        setLedgerBanner({
          kind: "ok",
          message: `Action ${res.action.id.slice(0, 8)} transitioned to ${res.action.state} by ${res.action.approver_id ?? `sandbox-${role}`}.`,
        });
        await loadSnapshot(role);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setLedgerBanner({
            kind: "error",
            message:
              err instanceof ApiRequestError
                ? err.message
                : "Failed to approve action",
          });
        }
      } finally {
        setBusyActionId(null);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const handleReject = useCallback(
    async (actionId: string) => {
      setBusyActionId(actionId);
      setLedgerBanner(null);
      const ctrl = beginAbortController();
      try {
        const res = await rejectAction({
          actionId,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        setLedgerBanner({
          kind: "ok",
          message: `Action ${res.action.id.slice(0, 8)} rejected (${res.action.state}).`,
        });
        await loadSnapshot(role);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setLedgerBanner({
            kind: "error",
            message:
              err instanceof ApiRequestError
                ? err.message
                : "Failed to reject action",
          });
        }
      } finally {
        setBusyActionId(null);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const handleReconcile = useCallback(
    async (actionId: string, resolution: "COMMIT_EXTERNAL" | "ABORT_SAFE") => {
      setBusyActionId(actionId);
      setLedgerBanner(null);
      const ctrl = beginAbortController();
      try {
        const res = await reconcileAction({
          actionId,
          resolution,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        setLedgerBanner({
          kind: "ok",
          message: `Quarantined action ${res.action.id.slice(0, 8)} reconciled (${resolution} -> ${res.action.state}).`,
        });
        await loadSnapshot(role);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setLedgerBanner({
            kind: "error",
            message:
              err instanceof ApiRequestError
                ? err.message
                : "Failed to reconcile action",
          });
        }
      } finally {
        setBusyActionId(null);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const handleRollback = useCallback(
    async (actionId: string) => {
      setBusyActionId(actionId);
      setLedgerBanner(null);
      const ctrl = beginAbortController();
      try {
        const res = await rollbackAction({
          actionId,
          role,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        setLedgerBanner({
          kind: "ok",
          message: `Action ${res.action.id.slice(0, 8)} rolled back to ${res.action.state}.`,
        });
        await loadSnapshot(role);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setLedgerBanner({
            kind: "error",
            message:
              err instanceof ApiRequestError
                ? err.message
                : "Failed to roll back action",
          });
        }
      } finally {
        setBusyActionId(null);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const handleSubmitAction = useCallback(
    async (input: {
      actionType: string;
      targetResource: string;
      amountCents: number;
      requireApproval: boolean;
    }) => {
      setSubmittingAction(true);
      setLedgerBanner(null);
      const ctrl = beginAbortController();
      try {
        const res = await submitSandboxAction({
          role,
          actionType: input.actionType,
          targetResource: input.targetResource,
          amountCents: input.amountCents,
          requireApproval: input.requireApproval,
          signal: ctrl.signal,
          onWarmupProgress: setWarmup,
        });
        setLedgerBanner({
          kind: "ok",
          message: `Created ${res.action.action_type} (${res.action.id.slice(0, 8)}) in ${res.action.state} requested by ${res.action.requester_id}.`,
        });
        await loadSnapshot(role);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setLedgerBanner({
            kind: "error",
            message:
              err instanceof ApiRequestError
                ? err.message
                : "Failed to submit sandbox action",
          });
        }
      } finally {
        setSubmittingAction(false);
        setWarmup(IDLE_WARMUP);
      }
    },
    [role, loadSnapshot],
  );

  const latestSnapshotVerdict = useMemo(() => {
    const first = snapshot.chaos_runs[0];
    if (!first) return null;
    return {
      runId: first.id,
      preset: first.preset,
      traceId: first.trace_id,
      durationMs: first.duration_ms,
      passed: first.passed,
      verdict: parseVerdict(first.verdict),
    };
  }, [snapshot.chaos_runs]);

  const mergedSpans = useMemo(() => {
    const byKey = new Map<string, OtelSpanRecord>();
    for (const s of snapshot.otel_spans) {
      byKey.set(`${s.trace_id}:${s.span_id}:${s.seq_id}`, s);
    }
    for (const s of fetchedSpans) {
      byKey.set(`${s.trace_id}:${s.span_id}:${s.seq_id}`, s);
    }
    return Array.from(byKey.values());
  }, [snapshot.otel_spans, fetchedSpans]);

  return (
    <div>
      <div className="sr-only" role="status" aria-live="polite">
        {liveAnnouncement}
      </div>

      <ControlBar
        cacheStatus={cacheStatus}
        demoRuntime={warmup.active ? "warming-up" : demoRuntime}
        fallbackReason={fallbackReason}
        generatedAt={snapshot.generated_at || null}
        snapshotLoading={snapshotLoading}
        onRefreshSnapshot={() => void loadSnapshot(role)}
        originHealth={originHealth}
        originChecking={originChecking}
        onWakeOrigin={() => void handleWakeOrigin()}
        role={role}
        onRoleChange={handleRoleChange}
        onCopyCli={(cmd, label) => void handleCopy(cmd, label)}
        copiedLabel={copiedLabel}
      />

      <SuiteNavStrip />

      <main id="main-console" className="workspace">
        {snapshotError && (
          <div className="inline-alert inline-alert--warn" role="alert">
            <span className="inline-alert-content">
              <AlertCircle size={16} strokeWidth={2} aria-hidden="true" />
              <span>Snapshot fetch issue: {snapshotError}</span>
            </span>
            <button
              type="button"
              className="btn btn-compact"
              onClick={() => void loadSnapshot(role)}
            >
              Retry Snapshot
            </button>
          </div>
        )}

        <ChaosPresetBar
          role={role}
          activePreset={activePreset}
          running={chaosRunning}
          warmup={warmup}
          errorMessage={chaosError}
          onRunPreset={(preset) => void handleRunChaos(preset)}
          onSwitchToOperator={() => handleRoleChange("operator")}
          onCancelWarmup={handleCancelWarmup}
        />

        <OracleGateMatrix
          activeResult={activeChaosResult}
          latestSnapshotVerdict={latestSnapshotVerdict}
          originAwake={originHealth?.status === "ok"}
          onInspectTrace={(traceId) => void handleInspectTrace(traceId)}
        />

        <LedgerTabs
          role={role}
          actions={snapshot.actions}
          outboxEvents={snapshot.outbox_events}
          chaosRuns={snapshot.chaos_runs}
          metrics={snapshot.metrics}
          busyActionId={busyActionId}
          submittingAction={submittingAction}
          banner={ledgerBanner}
          onApprove={(id) => void handleApprove(id)}
          onReject={(id) => void handleReject(id)}
          onReconcile={(id, res) => void handleReconcile(id, res)}
          onRollback={(id) => void handleRollback(id)}
          onSubmitAction={handleSubmitAction}
          onSelectTrace={(traceId) => void handleInspectTrace(traceId)}
          onClearBanner={() => setLedgerBanner(null)}
        />

        <TraceWaterfall
          spans={mergedSpans}
          selectedTraceId={selectedTraceId}
          loadingTrace={loadingTrace}
          onSelectTraceId={(id) => setSelectedTraceId(id)}
          onFetchTraceFromOrigin={(id) => void handleInspectTrace(id)}
        />

        <VerificationLab
          role={role}
          wasiResult={wasiResult}
          wasiRunning={wasiRunning}
          wasiError={wasiError}
          onRunWasiProbe={(probe, path) => void handleRunWasiProbe(probe, path)}
          temporalResult={temporalResult}
          temporalRunning={temporalRunning}
          temporalError={temporalError}
          onRunTemporalReplay={(inject) => void handleRunTemporalReplay(inject)}
          onSwitchToOperator={() => handleRoleChange("operator")}
        />

        <QuickstartStrip
          copiedLabel={copiedLabel}
          onCopy={(cmd, label) => void handleCopy(cmd, label)}
        />
      </main>

      <footer className="console-footer">
        <span>ActGuard · Apache-2.0 Open Source Action Control Plane</span>
        <span className="mono">
          Boundaries: PostgreSQL 16 Lease Fencing · Four-Eyes SQL RBAC · Raw-Body HMAC-SHA256
        </span>
      </footer>
    </div>
  );
}
