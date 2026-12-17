---
version: 1
slug: "console"
primary_target: "console"
related_targets: []
---

# Surface Brief: ActGuard Interactive Console (`web/`)

- **Visitor Mode:** Operate (interactive control-plane sandbox + verification ledger)
- **Primary Target:** `web/src/app/page.tsx` (static export `web/out/`)
- **Primary Users:** Backend/infra/AI-platform engineers evaluating ActGuard in zero-login `<50ms` mode; secondary: security & compliance reviewers inspecting four-eyes RBAC, HMAC replay bounds, and header-redacted traces.
- **Core Tasks:**
  1. Inspect live PostgreSQL 16 lock/ledger state on initial mount via `GET /api/snapshot` without waking sleeping backend compute.
  2. Switch sandbox roles (`viewer`, `operator`, `approver`) and inspect role-gated actions (`Approve`, `Reject`, `Reconcile`, `Rollback`) with four-eyes RBAC enforcement (`approver_id <> requester_id`).
  3. Trigger 1-click chaos presets (`concurrent_refund_hmac_rbac`, `midflight_crash_reconcile`, `mcp_tool_smuggling`), observe transparent `202 Accepted` warm-up progress when compute is sleeping, and verify deterministic pass/fail assertions in the Exogenous Oracle Gate Matrix and interactive W3C Trace Waterfall.
  4. Copy `npx @jpili/actguard init` and `docker compose up` onboarding commands with accessible confirmation.
- **Hard Constraints:** Zero login wall; zero Render wake on initial load (`GET /api/snapshot` only); zero pricing tables or commercial sales banners; zero outbound links to personal portfolios/freelance sites; WCAG 2.1 AA keyboard navigation and live-region status updates.

## Direction contract

THESIS: ActGuard's console behaves like a flight-test telemetry reduction sheet where every side-effect guarantee is proven live against SQL rows, HMAC boundaries, and span timings rather than wrapped in dark-mode SaaS glow or static marketing cards.

OWN-WORLD: Cool-platinum engineering ground (`#F4F5F7`) with elevated pure-paper work surfaces (`#FFFFFF`), deep obsidian header/control bar (`#11161D`), crisp `1px` architectural hairlines (`#D5DBE3`), steel-cobalt primary actions (`#1D4ED8`), and strict semantic state inks reserved exclusively for boundary verdicts (`#15803D` verified, `#B45309` quarantine `NEEDS_RECONCILIATION`, `#B91C1C` fail-closed/rejected). Workhorse geometric sans paired with tabular `JetBrains Mono` at a tight `1.15` scale (`rem`), `1px` boxed module density, and `prefers-reduced-motion` instant swaps.

STORY: Within seconds of loading, an engineer sees real Neon PostgreSQL action/lease state (`<50ms`, zero backend wake), switches between `operator` and `approver`, fires a chaos preset (watching transparent `202` compute warm-up only if needed), reads the Exogenous Oracle Gate Matrix's expected-vs-actual proofs, drills into the redacted W3C trace waterfall, and copies `npx @jpili/actguard init`.

FIRST VIEWPORT: Top obsidian control bar (`#11161D`) carrying brand mark, passive Neon snapshot status chip + manual Wake button, Sandbox Role Switcher (`viewer` | `operator` | `approver`), and copyable `npx @jpili/actguard init` snippet. Immediately below, a shared modular grid splits into: (1) primary 1-click Chaos Falsification Preset bar + inline `202` warm-up progress strip (`role="status"`), (2) the signature **Exogenous Oracle Gate Matrix** stamping each boundary invariant (`IDEMPOTENCY`, `FOUR_EYES_RBAC`, `HMAC_REPLAY`, `CRASH_LEASE`, `MCP_CLAMP`, `ORIGIN_SECRET`) with expected-vs-actual results, and (3) live PostgreSQL Actions & Leases table alongside the interactive W3C Trace Waterfall & attribute drawer.

FORM: Flight-Test Verification & Telemetry Reduction Sheet, candidate #6 of 7 grounded directions (`seed:dd240bfddb437f54`), code-led per Operate mode and `.impeccable/config.json`.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
