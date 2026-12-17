"use client";

import React, { useMemo, useState } from "react";
import { GitBranch, RefreshCw, ShieldAlert } from "lucide-react";
import type { OtelSpanRecord } from "@/lib/types";

interface TraceWaterfallProps {
  spans: OtelSpanRecord[];
  selectedTraceId: string | null;
  loadingTrace: boolean;
  onSelectTraceId: (traceId: string) => void;
  onFetchTraceFromOrigin: (traceId: string) => void;
}

export function parseNsBigInt(raw: string | number | undefined | null): bigint {
  if (raw === undefined || raw === null) return 0n;
  const text = String(raw).trim();
  if (!text) return 0n;
  const integerPart = text.split(".")[0];
  try {
    return BigInt(integerPart);
  } catch {
    return 0n;
  }
}

export function formatDurationFromNs(durationNs: bigint): string {
  if (durationNs < 1_000n) {
    return `${durationNs.toString()} ns`;
  }
  if (durationNs < 1_000_000n) {
    const tenths = (durationNs * 10n) / 1_000n;
    const whole = tenths / 10n;
    const frac = tenths % 10n;
    return `${whole.toString()}.${frac.toString()} us`;
  }
  const hundredthsMs = (durationNs * 100n) / 1_000_000n;
  const wholeMs = hundredthsMs / 100n;
  const fracMs = (hundredthsMs % 100n).toString().padStart(2, "0");
  return `${wholeMs.toString()}.${fracMs} ms`;
}

function isRedactedDisplay(key: string, value: unknown): boolean {
  const valStr = typeof value === "string" ? value : JSON.stringify(value ?? "");
  if (valStr.includes("[REDACTED]")) return true;
  const lowerKey = key.toLowerCase();
  return (
    lowerKey.includes("authorization") ||
    lowerKey.includes("x-origin-secret") ||
    lowerKey.includes("stripe-signature") ||
    lowerKey.includes("cookie")
  );
}

export function TraceWaterfall({
  spans,
  selectedTraceId,
  loadingTrace,
  onSelectTraceId,
  onFetchTraceFromOrigin,
}: TraceWaterfallProps) {
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);

  const traceIds = useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const s of spans) {
      if (s.trace_id && !seen.has(s.trace_id)) {
        seen.add(s.trace_id);
        list.push(s.trace_id);
      }
    }
    return list;
  }, [spans]);

  const activeTraceId =
    selectedTraceId && traceIds.includes(selectedTraceId)
      ? selectedTraceId
      : (traceIds[0] ?? null);

  const traceSpans = useMemo(() => {
    if (!activeTraceId) return [];
    const filtered = spans.filter((s) => s.trace_id === activeTraceId);
    return filtered.sort((a, b) => {
      const sa = parseNsBigInt(a.start_time_ns);
      const sb = parseNsBigInt(b.start_time_ns);
      if (sa < sb) return -1;
      if (sa > sb) return 1;
      return 0;
    });
  }, [spans, activeTraceId]);

  const { minStartNs, totalDurationNs } = useMemo(() => {
    if (traceSpans.length === 0) {
      return { minStartNs: 0n, totalDurationNs: 1n };
    }
    let minStart = parseNsBigInt(traceSpans[0].start_time_ns);
    let maxEnd = minStart + parseNsBigInt(traceSpans[0].duration_ns);
    for (const s of traceSpans) {
      const st = parseNsBigInt(s.start_time_ns);
      const dur = parseNsBigInt(s.duration_ns);
      const en = st + dur;
      if (st < minStart) minStart = st;
      if (en > maxEnd) maxEnd = en;
    }
    const diff = maxEnd - minStart;
    return {
      minStartNs: minStart,
      totalDurationNs: diff > 0n ? diff : 1n,
    };
  }, [traceSpans]);

  const spanIdsInTrace = useMemo(
    () => new Set(traceSpans.map((s) => s.span_id)),
    [traceSpans],
  );

  const activeSpan =
    traceSpans.find((s) => s.span_id === selectedSpanId) ?? traceSpans[0] ?? null;

  return (
    <section id="trace-waterfall" className="sheet-panel" aria-labelledby="waterfall-heading">
      <div className="sheet-header">
        <div>
          <h2 id="waterfall-heading" className="sheet-heading">
            <GitBranch size={16} strokeWidth={2} aria-hidden="true" />
            <span>W3C Trace Waterfall &amp; Redacted Span Inspector</span>
          </h2>
          <p className="sheet-subtitle">
            64-bit nanosecond span alignment via BigInt with automatic secret/header redaction.
          </p>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
          {traceIds.length > 0 && (
            <>
              <label htmlFor="trace-selector" className="sr-only">
                Select W3C Trace ID
              </label>
              <select
                id="trace-selector"
                className="field-select"
                value={activeTraceId ?? ""}
                onChange={(e) => {
                  setSelectedSpanId(null);
                  onSelectTraceId(e.target.value);
                }}
              >
                {traceIds.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </>
          )}

          {activeTraceId && (
            <button
              type="button"
              className="btn btn-compact"
              disabled={loadingTrace}
              onClick={() => onFetchTraceFromOrigin(activeTraceId)}
            >
              <RefreshCw size={13} strokeWidth={1.75} aria-hidden="true" />
              <span>{loadingTrace ? "Fetching..." : "Fetch Full Trace"}</span>
            </button>
          )}
        </div>
      </div>

      {traceSpans.length === 0 ? (
        <div className="sheet-body" style={{ color: "var(--color-ink-secondary)", fontSize: "var(--text-sm)" }}>
          No OpenTelemetry spans recorded for this selection yet. Run a Chaos Preset to capture live spans.
        </div>
      ) : (
        <div className="waterfall-layout">
          <div className="waterfall-timeline" role="listbox" aria-label="Trace spans">
            {traceSpans.map((span) => {
              const startNs = parseNsBigInt(span.start_time_ns);
              const durNs = parseNsBigInt(span.duration_ns);
              const offsetNs = startNs > minStartNs ? startNs - minStartNs : 0n;
              const leftPct = Math.min(
                98,
                Math.max(0, Number((offsetNs * 10000n) / totalDurationNs) / 100),
              );
              const widthPct = Math.min(
                100 - leftPct,
                Math.max(2, Number((durNs * 10000n) / totalDurationNs) / 100),
              );
              const isChild =
                Boolean(span.parent_span_id) && spanIdsInTrace.has(span.parent_span_id);
              const isError = span.status_code.toUpperCase() === "ERROR";
              const isSelected = activeSpan?.span_id === span.span_id;

              return (
                <button
                  key={`${span.seq_id}-${span.span_id}`}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className="waterfall-row"
                  onClick={() => setSelectedSpanId(span.span_id)}
                >
                  <div
                    style={{
                      paddingLeft: isChild ? "16px" : "0px",
                      minWidth: 0,
                    }}
                  >
                    <div
                      className="mono"
                      style={{
                        fontSize: "var(--text-xs)",
                        fontWeight: 600,
                        color: "var(--color-ink-primary)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {isChild ? "|- " : ""}
                      {span.name}
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: "var(--text-xs)",
                        color: "var(--color-ink-secondary)",
                      }}
                    >
                      {span.service_name} · seq {span.seq_id}
                    </div>
                  </div>

                  <div className="waterfall-bar-track" aria-hidden="true">
                    <div
                      className={`waterfall-bar ${isError ? "waterfall-bar--error" : ""}`}
                      style={{
                        left: `${leftPct}%`,
                        width: `${widthPct}%`,
                      }}
                    />
                  </div>

                  <div
                    className="mono tabular-nums"
                    style={{
                      fontSize: "var(--text-xs)",
                      textAlign: "right",
                      color: isError ? "var(--color-rejected-ink)" : "var(--color-ink-primary)",
                      fontWeight: isError ? 600 : 500,
                    }}
                  >
                    {formatDurationFromNs(durNs)}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="inspector-pane" aria-live="polite">
            {activeSpan ? (
              <div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                    paddingBottom: "8px",
                    borderBottom: "1px solid var(--color-hairline)",
                  }}
                >
                  <span className="mono" style={{ fontSize: "var(--text-sm)", fontWeight: 600 }}>
                    {activeSpan.name}
                  </span>
                  <span
                    className={
                      activeSpan.status_code.toUpperCase() === "ERROR"
                        ? "badge badge--fail"
                        : "badge badge--pass"
                    }
                  >
                    {activeSpan.status_code}
                  </span>
                </div>

                <dl className="attr-grid">
                  <dt className="attr-key">trace_id</dt>
                  <dd className="attr-val" style={{ margin: 0 }}>
                    {activeSpan.trace_id}
                  </dd>
                  <dt className="attr-key">span_id</dt>
                  <dd className="attr-val" style={{ margin: 0 }}>
                    {activeSpan.span_id}
                  </dd>
                  <dt className="attr-key">parent_span_id</dt>
                  <dd className="attr-val" style={{ margin: 0 }}>
                    {activeSpan.parent_span_id || "root"}
                  </dd>
                  <dt className="attr-key">start_time_ns</dt>
                  <dd className="attr-val" style={{ margin: 0 }}>
                    {activeSpan.start_time_ns}
                  </dd>
                  <dt className="attr-key">duration_ns</dt>
                  <dd className="attr-val" style={{ margin: 0 }}>
                    {activeSpan.duration_ns} ({formatDurationFromNs(parseNsBigInt(activeSpan.duration_ns))})
                  </dd>

                  {Object.entries(activeSpan.attributes ?? {}).map(([key, val]) => {
                    const redacted = isRedactedDisplay(key, val);
                    const formatted =
                      typeof val === "string" ? val : JSON.stringify(val);
                    return (
                      <React.Fragment key={key}>
                        <dt className="attr-key">{key}</dt>
                        <dd
                          className={`attr-val ${redacted ? "attr-val--redacted" : ""}`}
                          style={{ margin: 0, display: "inline-flex", alignItems: "center", gap: "4px" }}
                        >
                          {redacted && (
                            <ShieldAlert size={12} strokeWidth={2} aria-hidden="true" />
                          )}
                          <span>{formatted}</span>
                        </dd>
                      </React.Fragment>
                    );
                  })}
                </dl>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}
