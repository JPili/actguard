---
name: ActGuard Verification Console
description: Flight-test telemetry reduction sheet for deterministic action control-plane verification, PostgreSQL lease fencing, and redacted W3C trace inspection.
colors:
  primary: "#1D4ED8"
  primary-hover: "#1E40AF"
  primary-tint: "#EFF6FF"
  primary-border: "#BFDBFE"
  ground: "#F4F5F7"
  surface: "#FFFFFF"
  instrument: "#ECEFF3"
  surface-hover: "#F8FAFC"
  obsidian: "#11161D"
  obsidian-elevated: "#1A222D"
  obsidian-hover: "#243040"
  obsidian-border: "#2A3544"
  obsidian-border-hover: "#3D4E63"
  hairline: "#D5DBE3"
  hairline-strong: "#B8C2CF"
  ink-primary: "#0F172A"
  ink-secondary: "#475569"
  ink-muted: "#526071"
  ink-on-obsidian: "#F1F5F9"
  ink-obsidian-secondary: "#94A3B8"
  focus-on-dark: "#60A5FA"
  verified-ink: "#15803D"
  verified-bg: "#DCFCE7"
  verified-border: "#86EFAC"
  quarantine-ink: "#92400E"
  quarantine-ring: "#B45309"
  quarantine-bg: "#FFFBEB"
  quarantine-border: "#F59E0B"
  rejected-ink: "#B91C1C"
  rejected-bg: "#FEE2E2"
  rejected-border: "#FCA5A5"
  inflight-ink: "#0369A1"
  inflight-bg: "#E0F2FE"
  inflight-border: "#7DD3FC"
  obsidian-ok: "#4ADE80"
  obsidian-warn: "#FBBF24"
  obsidian-err: "#F87171"
typography:
  headline:
    fontFamily: "Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "-0.015em"
  body:
    fontFamily: "Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0em"
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.45
    letterSpacing: "0em"
rounded:
  sm: "4px"
  md: "6px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.surface}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  button-obsidian:
    backgroundColor: "{colors.obsidian-elevated}"
    textColor: "{colors.ink-on-obsidian}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "36px"
  sheet-panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.md}"
    padding: "16px"
  badge-quarantine:
    backgroundColor: "{colors.quarantine-bg}"
    textColor: "{colors.quarantine-ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "2px 7px"
---

# Design System: ActGuard Verification Console

## Overview

**Creative North Star: "The Flight-Test Telemetry Reduction Sheet"**

ActGuard's console treats agentic side-effect safety as an engineering verification bench rather than a marketing dashboard. Every surface on the screen works like a calibrated telemetry reduction sheet: cool-platinum paper ground, crisp architectural hairlines, tabular monospace timestamps, and unmistakable semantic state inks reserved strictly for boundary verdicts.

Rather than decorative dark-mode glow, hero KPI cards, or floating nested containers, the interface prioritizes fast visual scanning and fail-closed clarity. Evaluators inspect live PostgreSQL lock and lease rows immediately, switch sandbox roles in the obsidian control rail, fire deterministic chaos falsification presets, and audit nanosecond-aligned W3C spans without leaving the sheet.

**Key Characteristics:**
- High-legibility daylight engineering ground paired with a single dark obsidian control rail for global context and role switching.
- Architectural 1px hairline divisions separating flush matrix cells, ledger tables, and span timelines with zero nested cards.
- Self-hosted Inter and JetBrains Mono faces ensuring zero external network requests under strict `connect-src 'self'` CSP.
- Semantic state inks strictly scoped to boundary verdicts (`PASS`, `NEEDS_RECONCILIATION` quarantine, `FAIL` / `REJECTED`).

## Colors

The palette anchors functional clarity on neutral cool platinum and deep ink, reserving steel cobalt for interactive focus/primary action and chromatic state inks exclusively for verification verdicts.

### Primary
- **Steel Cobalt** (`primary`): Primary action buttons, active sandbox role pill, chaos trigger highlights, W3C span bars, and keyboard focus rings on light surfaces.
- **Deep Cobalt** (`primary-hover`): Hover and active state for primary actions.
- **Cobalt Wash** (`primary-tint`): Subtle hover and selected-row wash on interactive chaos triggers and trace waterfall rows.

### Neutral
- **Cool Platinum** (`ground`): Page canvas background separating sheet panels without heavy drop shadows.
- **Calibration Paper** (`surface`): Work surface for ledger tables, matrix panels, and trace timelines.
- **Instrument Gray** (`instrument`): Sheet panel headers, secondary table headers, and waterfall bar tracks.
- **Obsidian Rail** (`obsidian`): Sticky top control bar (`#11161D`) anchoring brand identity, passive snapshot status, origin wake control, role switcher, and CLI copy pill.
- **Architectural Hairline** (`hairline`): Universal 1px border framing panels, matrix columns, and table rows.
- **Slate Ink** (`ink-primary` / `ink-secondary`): High-contrast primary copy and secondary metadata labels.

### Semantic State Inks
- **Verified Green** (`verified-ink` / `verified-bg`): `COMPLETED`, `APPROVED`, `PUBLISHED`, and `VERDICT PASS` boundary assertions.
- **Quarantine Amber** (`quarantine-ink` / `quarantine-ring` / `quarantine-bg`): `NEEDS_RECONCILIATION` crash-lease quarantine rows and `202` warm-up progress strips, reinforced with a 2px ring.
- **Fail-Closed Crimson** (`rejected-ink` / `rejected-bg`): `REJECTED`, `FAILED`, `403 four_eyes_violation` alerts, and error W3C spans.
- **In-Flight Cerulean** (`inflight-ink` / `inflight-bg`): `IN_FLIGHT`, `PENDING_APPROVAL`, and `PENDING` outbox rows.

### Named Rules
**The Verdict-Only Chroma Rule.** Semantic green, amber, and crimson inks appear exclusively on state badges, `202` warm-up strips, inline error/success alerts, and error trace spans, never as decorative card borders or background illustrations.

**The Obsidian Isolation Rule.** Dark surface tokens (`obsidian`, `obsidian-elevated`, `obsidian-border`) belong solely to the top global control bar so evaluators immediately distinguish global sandbox context from telemetry data sheets.

## Typography

**Display / Body Font:** Self-hosted `Inter` (`@fontsource/inter`, weights 400, 500, 600, 700)
**Label / Telemetry Mono Font:** Self-hosted `JetBrains Mono` (`@fontsource/jetbrains-mono`, weights 400, 500, 600)

**Character:** Tight, unembellished geometric sans for structural headings and controls paired with tabular monospace for action IDs, currency cents, 64-bit nanosecond timestamps, and Exogenous Oracle assertions.

### Hierarchy
- **Headline** (weight 600, 1rem, line-height 1.4, -0.015em tracking): Panel and section titles inside `.sheet-header`.
- **Body** (weight 400, 0.875rem, line-height 1.5): Explanatory descriptions, alert messages, and table content.
- **Label** (weight 600, 0.75rem, line-height 1.4): Table column headers, form field labels, and control captions.
- **Telemetry Mono** (weight 500, 0.75rem, line-height 1.45, `tabular-nums`): UUID prefixes, `trace_id`, `start_time_ns`, `duration_ns`, SQL check names, and CLI snippets.

### Named Rules
**The Zero-Kicker Rule.** Headings stand on their own without uppercase eyebrow labels or numbered section tags above them.

**The Tabular Numerals Rule.** Every timestamp, duration, currency amount, attempt counter, and `seq_id` renders with `font-variant-numeric: tabular-nums` so columns align vertically during live state updates.

## Layout

The console renders inside a centered `1440px` max-width workspace (`20px` desktop padding, `12px` mobile padding) organized as a vertical stack of full-width architectural sheet panels separated by `20px` vertical gaps:

1. **Obsidian Control Bar**: Sticky `100%` header (`position: static` below `768px` so mobile scrolling remains unobstructed) wrapping brand identity, passive snapshot status chip, `Refresh`, `Wake Origin`, 3-way `Role Switcher`, and `npx @jpili/actguard init` copy pill.
2. **Deterministic Chaos Falsification**: 3-column flush preset grid (`1fr` on `<= 768px`) plus conditional `role="status"` `202` warm-up progress strip.
3. **Exogenous Oracle Gate Matrix**: 6-column flush boundary invariant row (`3x2` below `1120px`, `2x3` below `768px`) directly above the expected-vs-actual assertion ledger.
4. **PostgreSQL State & Audit Ledger**: Tabbed panel (`Actions & Leases`, `Outbox Events`, `Chaos Runs`) with inline telemetry totals and horizontally scrollable data tables (`overflow-x: auto`).
5. **W3C Trace Waterfall & Redacted Span Inspector**: `1.45fr / 1fr` split timeline and attribute inspector (`1fr` stacked below `1120px`).
6. **Self-Serve OSS Quickstart**: 2-column command strip (`1fr` on `<= 768px`) with accessible copy confirmation.

## Elevation & Depth

Surfaces are flat by default and rely on background contrast (`#FFFFFF` over `#F4F5F7`) and `1px` `#D5DBE3` hairlines rather than drop shadows.

### Shadow Vocabulary
- **Quarantine Ring** (`box-shadow: 0 0 0 2px #B45309`): Applied exclusively to `NEEDS_RECONCILIATION` badges so mid-flight crash quarantines cannot be missed during triage.
- **Pressed Trigger Underline** (`box-shadow: inset 0 -2px 0 0 #1D4ED8`): Applied inside flush chaos preset cells while actively executing.

### Named Rules
**The Flat-By-Default Rule.** Sheet panels and table cells carry zero ambient blur shadows at rest; separation comes strictly from 1px architectural hairlines.

## Shapes

Corners stay restrained and orthogonal: `4px` (`--radius-sm`) for buttons, badges, inputs, and status chips; `6px` (`--radius-md`) for outer sheet panels; and `0px` for internal flush matrix cells, waterfall rows, and table rows so dividers meet panel edges cleanly.

## Components

### Buttons
- **Shape:** Subtle architectural corner (`4px` radius).
- **Primary:** Steel cobalt background (`#1D4ED8`), pure white ink (`#FFFFFF`), `36px` height (`40px` on `<= 768px`), `0 12px` horizontal padding (`0 9px` compact).
- **Hover / Focus:** Transitions over `150ms ease` to Deep Cobalt (`#1E40AF`) with a `2px` `#1D4ED8` focus ring (`outline-offset: 2px`).
- **Secondary / Obsidian:** Paper background with `1px` `#B8C2CF` border on light surfaces; `#1A222D` background with `1px` `#2A3544` border and `#60A5FA` focus ring on the obsidian bar.

### Chips & State Badges
- **Style:** Monospace `0.75rem` weight `600`, `2px 7px` padding, `4px` radius, full `1px` semantic border.
- **Quarantine Variant:** `#FFFBEB` background, `#92400E` ink, `#B45309` 2px outer ring plus leading triangle icon.

### Sheet Panels
- **Corner Style:** `6px` outer radius with `1px` `#D5DBE3` full perimeter border.
- **Header:** `#ECEFF3` instrument band separated by a `1px` bottom hairline.
- **Internal Padding:** `16px` on body panels, `0px` when hosting flush tables or matrix cells.

### Inputs & Selectors
- **Style:** `36px` height (`40px` on `<= 768px`), `1px` `#B8C2CF` border, `4px` radius, monospace `0.75rem` tabular text, `#1D4ED8` caret color.
- **Focus:** `2px` `#1D4ED8` outline with `2px` offset.

### Navigation (Role Switcher & Ledger Tabs)
- **Role Switcher:** WAI-ARIA `radiogroup` inside the obsidian bar with arrow-key support (`viewer`, `operator`, `approver`) and `#1D4ED8` active segment fill.
- **Ledger Tabs:** WAI-ARIA `tablist` with arrow-key cycling (`Actions & Leases`, `Outbox Events`, `Chaos Runs`), raising the active tab onto `#FFFFFF` with a `1px` `#D5DBE3` border.

### Signature Component: Exogenous Oracle Gate Matrix
- **Behavior:** Combines a 6-cell boundary invariant strip (`IDEMPOTENCY`, `FOUR_EYES_RBAC`, `HMAC_REPLAY`, `CRASH_LEASE`, `MCP_CLAMP`, `ORIGIN_SECRET`) with a live expected-vs-actual assertion table and trace-jump button directly above the ledger.

## Do's and Don'ts

### Do:
- **Do** self-host `Inter` and `JetBrains Mono` via `@fontsource` so the static export emits zero external font requests under `connect-src 'self'`.
- **Do** parse and format `start_time_ns` and `duration_ns` exclusively with `BigInt` so 64-bit nanosecond epoch timestamps retain full precision.
- **Do** keep `GET /api/snapshot` strictly passive on initial mount and surface `202` warm-up progress via `role="status"` when mutating a sleeping origin.
- **Do** preserve instant state transitions under `@media (prefers-reduced-motion: reduce)`.

### Don't:
- **Don't** render kickers/eyebrows above headings, hero-metric stat cards, or nested cards inside sheet panels.
- **Don't** use one-sided `border-left` accent bars on rounded alert boxes; always frame inline alerts with a full 4-sided `1px` border.
- **Don't** use emoji or raw Unicode glyphs in place of `lucide-react` icons, or leak pricing tables, commercial CTAs, or external portfolio links into the console.
