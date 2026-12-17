"use client";

import React from "react";
import { Activity, AlertCircle, Cpu, Play, ShieldAlert, X } from "lucide-react";
import type { ChaosPreset, SandboxRole, WarmupProgressState } from "@/lib/types";

interface ChaosPresetBarProps {
  role: SandboxRole;
  activePreset: ChaosPreset | null;
  running: boolean;
  warmup: WarmupProgressState;
  errorMessage: string | null;
  onRunPreset: (preset: ChaosPreset) => void;
  onSwitchToOperator: () => void;
  onCancelWarmup: () => void;
}

const PRESETS: ReadonlyArray<{
  id: ChaosPreset;
  title: string;
  tag: string;
  description: string;
}> = [
  {
    id: "concurrent_refund_hmac_rbac",
    title: "20x Duplicate Refund + Forged HMAC + RBAC",
    tag: "IDEMPOTENCY · HMAC · 4-EYES",
    description:
      "Fires 20 concurrent identical refunds, forged/expired Stripe signatures, and same-actor escalation.",
  },
  {
    id: "midflight_crash_reconcile",
    title: "Mid-Flight Crash -> NEEDS_RECONCILIATION",
    tag: "LEASE FENCING · QUARANTINE",
    description:
      "Expires an active worker lease mid-flight, reaps into quarantine, fences stale worker, and aborts safely.",
  },
  {
    id: "mcp_tool_smuggling",
    title: "MCP Tool-Smuggling Intercept",
    tag: "JSON-RPC · POLICY CLAMP",
    description:
      "Tests zero-width character tool smuggling (-32003), blocked shell.exec, and write approval gates (-32004).",
  },
];

export function ChaosPresetBar({
  role,
  activePreset,
  running,
  warmup,
  errorMessage,
  onRunPreset,
  onSwitchToOperator,
  onCancelWarmup,
}: ChaosPresetBarProps) {
  const pct = warmup.active ? Math.min(95, 15 + warmup.attempt * 15) : 0;

  return (
    <section className="sheet-panel" aria-labelledby="chaos-bar-heading">
      <div className="sheet-header">
        <div>
          <h1 id="chaos-bar-heading" className="sheet-heading">
            <Activity size={16} strokeWidth={2} aria-hidden="true" />
            <span>Deterministic Chaos Falsification</span>
          </h1>
          <p className="sheet-subtitle">
            Execute live protocol boundary checks against PostgreSQL 16 and the Go supervisor.
          </p>
        </div>

        <div className="telemetry-inline">
          <span>
            Actor: <strong>sandbox-{role}</strong>
          </span>
          <span>
            Required role for chaos: <strong>operator</strong>
          </span>
        </div>
      </div>

      <div className="sheet-body" style={{ padding: 0 }}>
        <div className="preset-grid">
          {PRESETS.map((preset) => {
            const isActive = activePreset === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                className="preset-btn"
                aria-pressed={isActive && running}
                disabled={running}
                onClick={() => onRunPreset(preset.id)}
              >
                <div className="preset-title-row">
                  <span className="preset-title">{preset.title}</span>
                  <span className="preset-run-pill">
                    <Play size={11} strokeWidth={2.25} aria-hidden="true" />
                    <span>Run</span>
                  </span>
                </div>
                <span className="preset-desc">{preset.description}</span>
                <span className="preset-tag">{preset.tag}</span>
              </button>
            );
          })}
        </div>

        {warmup.active && (
          <div
            className="warmup-strip"
            role="status"
            aria-live="polite"
            style={{ margin: "12px 16px" }}
          >
            <div className="warmup-row">
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <Cpu size={15} strokeWidth={2} aria-hidden="true" />
                <span>
                  Origin compute waking up (202 Accepted) — polling /healthz every{" "}
                  <span className="mono">{warmup.retryAfterMs}ms</span> · probe #{warmup.attempt} (
                  {warmup.targetLabel})
                </span>
              </span>
              <button
                type="button"
                className="btn btn-compact"
                onClick={onCancelWarmup}
                aria-label="Cancel warm-up polling"
              >
                <X size={13} strokeWidth={2} aria-hidden="true" />
                <span>Cancel</span>
              </button>
            </div>
            <div
              className="warmup-track"
              role="progressbar"
              aria-label="Origin warm-up progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={pct}
            >
              <div className="warmup-fill" style={{ width: `${pct}%` }} />
            </div>
          </div>
        )}

        {errorMessage && (
          <div
            className="inline-alert inline-alert--error"
            role="alert"
            style={{ margin: "12px 16px" }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
              {role !== "operator" ? (
                <ShieldAlert size={16} strokeWidth={2} aria-hidden="true" />
              ) : (
                <AlertCircle size={16} strokeWidth={2} aria-hidden="true" />
              )}
              <span>{errorMessage}</span>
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
      </div>
    </section>
  );
}
