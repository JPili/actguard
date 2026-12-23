"use client";

import React, { useRef } from "react";
import { Check, Copy, RefreshCw, ShieldCheck, Terminal, Zap } from "lucide-react";
import { formatDemoRuntimeLabel } from "@/lib/api";
import type {
  DemoRuntimeMode,
  EdgeCacheStatus,
  HealthResponse,
  SandboxRole,
} from "@/lib/types";

interface ControlBarProps {
  cacheStatus: EdgeCacheStatus;
  demoRuntime: DemoRuntimeMode;
  fallbackReason: string | null;
  generatedAt: string | null;
  snapshotLoading: boolean;
  onRefreshSnapshot: () => void;
  originHealth: HealthResponse | null;
  originChecking: boolean;
  onWakeOrigin: () => void;
  role: SandboxRole;
  onRoleChange: (role: SandboxRole) => void;
  onCopyCli: (command: string, label: string) => void;
  copiedLabel: string | null;
}

const ROLES: readonly SandboxRole[] = ["viewer", "operator", "approver"];

function formatTimeShort(iso: string | null): string {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return d.toISOString().slice(11, 19) + "Z";
}

export function ControlBar({
  cacheStatus,
  demoRuntime,
  fallbackReason,
  generatedAt,
  snapshotLoading,
  onRefreshSnapshot,
  originHealth,
  originChecking,
  onWakeOrigin,
  role,
  onRoleChange,
  onCopyCli,
  copiedLabel,
}: ControlBarProps) {
  const roleButtonRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleRoleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      nextIdx = (idx + 1) % ROLES.length;
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      nextIdx = (idx - 1 + ROLES.length) % ROLES.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = ROLES.length - 1;
    }
    if (nextIdx !== null) {
      e.preventDefault();
      onRoleChange(ROLES[nextIdx]);
      roleButtonRefs.current[nextIdx]?.focus();
    }
  };

  const dotClass =
    cacheStatus === "HIT" || cacheStatus === "LOCAL"
      ? "status-dot status-dot--ok"
      : cacheStatus === "STALE"
        ? "status-dot status-dot--warn"
        : "status-dot status-dot--ok";

  const cliCopied = copiedLabel === "topbar-cli";
  const runtimeLabel = formatDemoRuntimeLabel(demoRuntime);
  const runtimeDotClass =
    demoRuntime === "live-origin"
      ? "status-dot status-dot--ok"
      : "status-dot status-dot--warn";

  return (
    <header className="obsidian-bar">
      <div className="obsidian-inner">
        <div className="brand-cluster">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={17} strokeWidth={2} />
          </div>
          <div>
            <div className="brand-title">ActGuard</div>
            <div className="brand-subtitle">Control Plane Sandbox · Apache-2.0</div>
          </div>
        </div>

        <div className="control-cluster">
          <div
            className="snapshot-chip"
            data-testid="runtime-pill"
            title={
              fallbackReason
                ? `Runtime mode from X-Demo-Runtime (${fallbackReason})`
                : "Runtime mode driven by X-Demo-Runtime"
            }
          >
            <span className={runtimeDotClass} aria-hidden="true" />
            <span>{runtimeLabel}</span>
          </div>

          <div
            className="snapshot-chip"
            title="Passive edge snapshot status from GET /api/snapshot (does not wake sleeping compute)"
          >
            <span className={dotClass} aria-hidden="true" />
            <span>
              Snapshot: <strong>{cacheStatus}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{formatTimeShort(generatedAt)}</span>
          </div>

          <button
            type="button"
            className="btn-obsidian"
            onClick={onRefreshSnapshot}
            disabled={snapshotLoading}
            aria-label="Refresh passive snapshot"
          >
            <RefreshCw size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{snapshotLoading ? "Syncing..." : "Refresh"}</span>
          </button>

          <button
            type="button"
            className="btn-obsidian"
            onClick={onWakeOrigin}
            disabled={originChecking}
            aria-label="Wake origin and probe /healthz"
          >
            <Zap size={14} strokeWidth={1.75} aria-hidden="true" />
            <span className="tabular-nums">
              {originChecking
                ? "Probing..."
                : originHealth?.status === "ok"
                  ? `Origin Awake${originHealth.pid ? ` (PID ${originHealth.pid})` : ""}`
                  : "Wake Origin"}
            </span>
          </button>

          <div
            className="role-switcher"
            role="radiogroup"
            aria-label="Sandbox role"
          >
            {ROLES.map((r, idx) => (
              <button
                key={r}
                ref={(el) => {
                  roleButtonRefs.current[idx] = el;
                }}
                type="button"
                role="radio"
                aria-checked={role === r}
                tabIndex={role === r ? 0 : -1}
                className="role-option"
                onClick={() => onRoleChange(r)}
                onKeyDown={(e) => handleRoleKeyDown(e, idx)}
              >
                {r}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="cli-copy-pill"
            onClick={() => onCopyCli("npx @jpili/actguard init", "topbar-cli")}
            aria-label="Copy npx @jpili/actguard init command"
          >
            <Terminal size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>npx @jpili/actguard init</span>
            {cliCopied ? (
              <Check size={13} strokeWidth={2} aria-hidden="true" />
            ) : (
              <Copy size={13} strokeWidth={1.75} aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
