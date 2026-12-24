"use client";

import React from "react";
import { ArrowUpRight, Layers } from "lucide-react";

interface SuiteConsoleLink {
  readonly label: string;
  readonly href: string;
  readonly current?: boolean;
}

const SUITE_LINKS: readonly SuiteConsoleLink[] = [
  {
    label: "ActGuard Console",
    href: "https://actguard-console.basespan.workers.dev",
    current: true,
  },
  {
    label: "VeriLedger Explorer",
    href: "https://veriledger-edge.basespan.workers.dev",
  },
  {
    label: "Chaos & Trace Bench",
    href: "https://actguard-infra-chaos-edge.basespan.workers.dev",
  },
  {
    label: "TurnBench RTC",
    href: "https://turnbench-rtc.basespan.workers.dev",
  },
];

export function SuiteNavStrip() {
  return (
    <nav className="suite-nav-bar" aria-label="Distributed verification suite">
      <div className="suite-nav-inner">
        <span className="suite-nav-label">
          <Layers size={13} strokeWidth={1.75} aria-hidden="true" />
          <span>Verification Suite</span>
        </span>
        <div className="suite-nav-links">
          {SUITE_LINKS.map((item) =>
            item.current ? (
              <a
                key={item.href}
                href={item.href}
                className="suite-nav-link suite-nav-link--active"
                aria-current="page"
              >
                <span>{item.label}</span>
              </a>
            ) : (
              <a
                key={item.href}
                href={item.href}
                target="_blank"
                rel="noopener noreferrer"
                className="suite-nav-link"
              >
                <span>{item.label}</span>
                <ArrowUpRight size={13} strokeWidth={1.75} aria-hidden="true" />
              </a>
            ),
          )}
        </div>
      </div>
    </nav>
  );
}
