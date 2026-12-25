# Security Policy

## Supported Versions

Security fixes apply to the `main` branch and `v0.2.x` release line across the Go control plane, `@jpili/actguard-sdk`, `@jpili/actguard` CLI, `JPili/actguard` GitHub Action, and Cloudflare Edge Worker.

Release artifacts published on GitHub Releases include a `sha256sums.txt` manifest. Verify downloaded binaries and tarballs with `sha256sum -c sha256sums.txt` before installation.

## Reporting a Vulnerability

Please do not open public issues, pull requests, or discussions for suspected security vulnerabilities.

Use GitHub Private Vulnerability Reporting to submit a confidential report directly to the maintainer:

- https://github.com/JPili/actguard/security/advisories/new

Include a clear description of the affected component (Go control plane, SQL migrations, TypeScript SDK/CLI/Action, or Cloudflare Edge Worker), reproduction steps against a local or offline instance, and the observed security impact.

## Scope and Safe Testing

- Test strictly against local or self-hosted instances (`docker compose up` or `go test ./...`).
- Do not run automated scanners, fuzzers, or denial-of-service probes against live sandbox deployments (`actguard-console.basespan.workers.dev`).
- Public sandboxes operate on synthetic zero-PII fixtures and test-mode webhook secrets (`whsec_test_*`); do not submit real credentials, tokens, or personal data.

## Response Targets

- Initial acknowledgement: within 3 business days.
- Triage and remediation plan: within 7 business days for confirmed issues.
