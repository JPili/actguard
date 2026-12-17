"use client";

import React from "react";
import { Check, Copy, Terminal } from "lucide-react";

interface QuickstartStripProps {
  copiedLabel: string | null;
  onCopy: (command: string, label: string) => void;
}

const SNIPPETS: ReadonlyArray<{ id: string; title: string; command: string }> = [
  {
    id: "quickstart-init",
    title: "Initialize local policy & starter config",
    command: "npx @jpili/actguard init",
  },
  {
    id: "quickstart-compose",
    title: "Boot PostgreSQL 16 + Go control plane locally",
    command: "docker compose up",
  },
];

export function QuickstartStrip({ copiedLabel, onCopy }: QuickstartStripProps) {
  return (
    <section className="sheet-panel" aria-labelledby="quickstart-heading">
      <div className="sheet-header">
        <div>
          <h2 id="quickstart-heading" className="sheet-heading">
            <Terminal size={16} strokeWidth={2} aria-hidden="true" />
            <span>Self-Serve OSS Quickstart</span>
          </h2>
          <p className="sheet-subtitle">
            Run ActGuard locally under Apache-2.0 with zero external dependencies.
          </p>
        </div>
      </div>

      <div className="sheet-body">
        <div className="quickstart-grid">
          {SNIPPETS.map((snippet) => {
            const isCopied = copiedLabel === snippet.id;
            return (
              <div key={snippet.id} className="snippet-box">
                <div style={{ minWidth: 0 }}>
                  <div
                    style={{
                      fontSize: "var(--text-xs)",
                      color: "var(--color-ink-secondary)",
                      marginBottom: "4px",
                    }}
                  >
                    {snippet.title}
                  </div>
                  <code className="snippet-code">{snippet.command}</code>
                </div>
                <button
                  type="button"
                  className="btn btn-compact"
                  onClick={() => onCopy(snippet.command, snippet.id)}
                  aria-label={`Copy ${snippet.command}`}
                >
                  {isCopied ? (
                    <>
                      <Check size={13} strokeWidth={2} aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy size={13} strokeWidth={1.75} aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
