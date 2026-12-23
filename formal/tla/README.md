# ActGuard TLA+ / TLC Formal Specification

Machine-checked TLA+ specification verifying ActGuard's core safety invariants and state-transition properties against `migrations/001_init.up.sql`, `internal/store/pg.go`, `internal/store/mem.go`, and `internal/mcp/mcp.go`.

## Files

- `ActGuard.tla`: Canonical state-machine specification (`Submit`, `Approve`, `Reject`, `Claim`, `Tick`, `ReapExpired`, `Complete`, `Fail`, `StaleAttemptModelCheck`, `ReconcileCommit`, `ReconcileAbort`, `Rollback`).
- `ActGuard.cfg`: Bounded finite-state TLC configuration (`Actions={"a1","a2"}`, `Workers={"w1","w2"}`, `Actors={"u1","u2"}`, `IdemKeys={"k1","k2"}`, `MaxAttempt=3`, `MaxTime=4`).
- `ActGuard_Buggy.tla`: Mutation test removing the `u # requester[a]` four-eyes RBAC guard from `Approve` to prove TLC catches invariant violations.

## Checked Invariants and Properties

### Single-State Invariants (`INVARIANT`)
1. `TypeOK`: All state variables remain within their typed domains.
2. `InvFourEyesRBAC`: Any assigned `approver[a]` differs from `requester[a]`, and `APPROVED`/`REJECTED` actions always record a non-null approver.
3. `InvWriteApprovalGate`: `WRITE_APPROVAL_REQUIRED` actions cannot enter `APPROVED`, `IN_FLIGHT`, `COMPLETED`, `FAILED`, `NEEDS_RECONCILIATION`, or `ROLLED_BACK` without a distinct approver.
4. `InvBlockedNeverAdmitted`: `BLOCKED` risk tier actions are never admitted (`state[a] = "NONE"`).
5. `InvLeaseFencing`: `state[a] = "IN_FLIGHT"` holds if and only if `lease_owner[a] # "NULL"` and `attempt[a] >= 1`.
6. `InvIdempotencyUnique`: Every mapped idempotency key points to a unique, admitted action (`state # "NONE"`).
7. `InvTerminalOutbox`: Terminal states (`COMPLETED`, `FAILED`, `REJECTED`, `ROLLED_BACK`) always have a corresponding atomic outbox record.

### Two-State Temporal Properties (`PROPERTY`)
1. `PropQuarantineNoDirectReclaim`: Actions in `NEEDS_RECONCILIATION` can never transition directly back to `IN_FLIGHT` or `QUEUED`.
2. `PropTerminalIrreversibility`: `REJECTED` and `ROLLED_BACK` are strictly absorbing; `COMPLETED` can only remain `COMPLETED` or transition to `ROLLED_BACK`.

## Running Locally with Pinned `tla2tools.jar`

```bash
curl -fsSL -o /tmp/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  /tmp/tla2tools.jar" | sha256sum -c -

cd formal/tla
# Must exit 0 with zero errors
java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC -workers auto -metadir /tmp/tlc-states -config ActGuard.cfg ActGuard.tla

# Mutation check: must exit non-zero and report InvFourEyesRBAC violation
! java -XX:+UseParallelGC -cp /tmp/tla2tools.jar tlc2.TLC -workers auto -metadir /tmp/tlc-states -config ActGuard.cfg ActGuard_Buggy.tla
```
