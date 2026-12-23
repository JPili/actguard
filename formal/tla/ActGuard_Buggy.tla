--------------------------- MODULE ActGuard_Buggy ---------------------------
(*
 * Deliberate mutation of ActGuard.tla for CI mutation testing:
 *   - Approve(a, u) omits the four-eyes RBAC guard `u # requester[a]`,
 *     allowing self-approval of WRITE_APPROVAL_REQUIRED actions.
 *
 * Running TLC against ActGuard.cfg MUST exit non-zero and report a violation
 * of InvFourEyesRBAC / InvWriteApprovalGate.
 *)

EXTENDS Naturals

CONSTANTS
    Actions,
    Workers,
    Actors,
    IdemKeys,
    RiskTiers,
    MaxAttempt,
    MaxTime

VARIABLES
    state,
    risk,
    requester,
    approver,
    lease_owner,
    lease_exp,
    attempt,
    idem_map,
    outbox,
    now

vars == <<state, risk, requester, approver, lease_owner, lease_exp, attempt, idem_map, outbox, now>>

States == {
    "NONE",
    "QUEUED",
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "IN_FLIGHT",
    "COMPLETED",
    "FAILED",
    "NEEDS_RECONCILIATION",
    "ROLLED_BACK"
}

OutboxEventTypes == {"REJECTED", "COMPLETED", "FAILED", "ROLLED_BACK"}
OutboxRecords == [action: Actions, event_type: OutboxEventTypes]

TypeOK ==
    /\ state \in [Actions -> States]
    /\ risk \in [Actions -> RiskTiers \cup {"NULL"}]
    /\ requester \in [Actions -> Actors \cup {"NULL"}]
    /\ approver \in [Actions -> Actors \cup {"NULL"}]
    /\ lease_owner \in [Actions -> Workers \cup {"NULL"}]
    /\ lease_exp \in [Actions -> 0..(MaxTime + 1)]
    /\ attempt \in [Actions -> 0..MaxAttempt]
    /\ idem_map \in [IdemKeys -> Actions \cup {"NULL"}]
    /\ outbox \subseteq OutboxRecords
    /\ now \in 0..MaxTime

Init ==
    /\ state = [a \in Actions |-> "NONE"]
    /\ risk = [a \in Actions |-> "NULL"]
    /\ requester = [a \in Actions |-> "NULL"]
    /\ approver = [a \in Actions |-> "NULL"]
    /\ lease_owner = [a \in Actions |-> "NULL"]
    /\ lease_exp = [a \in Actions |-> 0]
    /\ attempt = [a \in Actions |-> 0]
    /\ idem_map = [k \in IdemKeys |-> "NULL"]
    /\ outbox = {}
    /\ now = 0

Submit(a, k, r, tier, start_in_flight, w) ==
    /\ tier # "BLOCKED"
    /\ IF idem_map[k] # "NULL"
       THEN UNCHANGED vars
       ELSE /\ state[a] = "NONE"
            /\ idem_map' = [idem_map EXCEPT ![k] = a]
            /\ requester' = [requester EXCEPT ![a] = r]
            /\ risk' = [risk EXCEPT ![a] = tier]
            /\ IF tier = "WRITE_APPROVAL_REQUIRED"
               THEN /\ state' = [state EXCEPT ![a] = "PENDING_APPROVAL"]
                    /\ UNCHANGED <<approver, lease_owner, lease_exp, attempt, outbox, now>>
               ELSE IF start_in_flight
                    THEN /\ state' = [state EXCEPT ![a] = "IN_FLIGHT"]
                         /\ lease_owner' = [lease_owner EXCEPT ![a] = w]
                         /\ attempt' = [attempt EXCEPT ![a] = 1]
                         /\ lease_exp' = [lease_exp EXCEPT ![a] = now + 1]
                         /\ UNCHANGED <<approver, outbox, now>>
                    ELSE /\ state' = [state EXCEPT ![a] = "QUEUED"]
                         /\ UNCHANGED <<approver, lease_owner, lease_exp, attempt, outbox, now>>

\* INJECTED BUG: Missing `u # requester[a]` four-eyes RBAC check!
Approve(a, u) ==
    /\ state[a] = "PENDING_APPROVAL"
    /\ state' = [state EXCEPT ![a] = "APPROVED"]
    /\ approver' = [approver EXCEPT ![a] = u]
    /\ UNCHANGED <<risk, requester, lease_owner, lease_exp, attempt, idem_map, outbox, now>>

Reject(a, u) ==
    /\ state[a] = "PENDING_APPROVAL"
    /\ u # requester[a]
    /\ state' = [state EXCEPT ![a] = "REJECTED"]
    /\ approver' = [approver EXCEPT ![a] = u]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "REJECTED"]}
    /\ UNCHANGED <<risk, requester, lease_owner, lease_exp, attempt, idem_map, now>>

Claim(a, w) ==
    /\ state[a] \in {"QUEUED", "APPROVED"}
    /\ attempt[a] < MaxAttempt
    /\ state' = [state EXCEPT ![a] = "IN_FLIGHT"]
    /\ lease_owner' = [lease_owner EXCEPT ![a] = w]
    /\ attempt' = [attempt EXCEPT ![a] = attempt[a] + 1]
    /\ lease_exp' = [lease_exp EXCEPT ![a] = now + 1]
    /\ UNCHANGED <<risk, requester, approver, idem_map, outbox, now>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<state, risk, requester, approver, lease_owner, lease_exp, attempt, idem_map, outbox>>

ReapExpired(a) ==
    /\ state[a] = "IN_FLIGHT"
    /\ now > lease_exp[a]
    /\ state' = [state EXCEPT ![a] = "NEEDS_RECONCILIATION"]
    /\ lease_owner' = [lease_owner EXCEPT ![a] = "NULL"]
    /\ lease_exp' = [lease_exp EXCEPT ![a] = 0]
    /\ UNCHANGED <<risk, requester, approver, attempt, idem_map, outbox, now>>

CanFencedFinish(a, w, att) ==
    /\ state[a] = "IN_FLIGHT"
    /\ lease_owner[a] = w
    /\ attempt[a] = att

Complete(a, w, att) ==
    /\ CanFencedFinish(a, w, att)
    /\ state' = [state EXCEPT ![a] = "COMPLETED"]
    /\ lease_owner' = [lease_owner EXCEPT ![a] = "NULL"]
    /\ lease_exp' = [lease_exp EXCEPT ![a] = 0]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "COMPLETED"]}
    /\ UNCHANGED <<risk, requester, approver, attempt, idem_map, now>>

Fail(a, w, att) ==
    /\ CanFencedFinish(a, w, att)
    /\ state' = [state EXCEPT ![a] = "FAILED"]
    /\ lease_owner' = [lease_owner EXCEPT ![a] = "NULL"]
    /\ lease_exp' = [lease_exp EXCEPT ![a] = 0]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "FAILED"]}
    /\ UNCHANGED <<risk, requester, approver, attempt, idem_map, now>>

StaleAttemptModelCheck(a, w_old, att_old) ==
    /\ state[a] # "NONE"
    /\ ~CanFencedFinish(a, w_old, att_old)
    /\ UNCHANGED vars

ReconcileCommit(a) ==
    /\ state[a] = "NEEDS_RECONCILIATION"
    /\ state' = [state EXCEPT ![a] = "COMPLETED"]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "COMPLETED"]}
    /\ UNCHANGED <<risk, requester, approver, lease_owner, lease_exp, attempt, idem_map, now>>

ReconcileAbort(a) ==
    /\ state[a] = "NEEDS_RECONCILIATION"
    /\ state' = [state EXCEPT ![a] = "ROLLED_BACK"]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "ROLLED_BACK"]}
    /\ UNCHANGED <<risk, requester, approver, lease_owner, lease_exp, attempt, idem_map, now>>

Rollback(a) ==
    /\ state[a] \in {"COMPLETED", "NEEDS_RECONCILIATION"}
    /\ state' = [state EXCEPT ![a] = "ROLLED_BACK"]
    /\ outbox' = outbox \cup {[action |-> a, event_type |-> "ROLLED_BACK"]}
    /\ UNCHANGED <<risk, requester, approver, lease_owner, lease_exp, attempt, idem_map, now>>

Next ==
    \/ \E a \in Actions, k \in IdemKeys, r \in Actors, tier \in RiskTiers, sif \in BOOLEAN, w \in Workers :
        Submit(a, k, r, tier, sif, w)
    \/ \E a \in Actions, u \in Actors :
        Approve(a, u) \/ Reject(a, u)
    \/ \E a \in Actions, w \in Workers :
        Claim(a, w)
    \/ Tick
    \/ \E a \in Actions :
        ReapExpired(a) \/ ReconcileCommit(a) \/ ReconcileAbort(a) \/ Rollback(a)
    \/ \E a \in Actions, w \in Workers, att \in 1..MaxAttempt :
        Complete(a, w, att) \/ Fail(a, w, att) \/ StaleAttemptModelCheck(a, w, att)

Spec == Init /\ [][Next]_vars

InvFourEyesRBAC ==
    /\ \A a \in Actions : (approver[a] # "NULL") => (approver[a] # requester[a])
    /\ \A a \in Actions : state[a] \in {"APPROVED", "REJECTED"} => approver[a] # "NULL"

InvWriteApprovalGate ==
    \A a \in Actions :
        (risk[a] = "WRITE_APPROVAL_REQUIRED" /\
         state[a] \in {"APPROVED", "IN_FLIGHT", "COMPLETED", "FAILED", "NEEDS_RECONCILIATION", "ROLLED_BACK"})
        => (approver[a] # "NULL" /\ approver[a] # requester[a])

InvBlockedNeverAdmitted ==
    \A a \in Actions : risk[a] = "BLOCKED" => state[a] = "NONE"

InvLeaseFencing ==
    \A a \in Actions :
        state[a] = "IN_FLIGHT" <=> (lease_owner[a] # "NULL" /\ attempt[a] >= 1)

InvIdempotencyUnique ==
    /\ \A k \in IdemKeys : (idem_map[k] # "NULL") => (state[idem_map[k]] # "NONE")
    /\ \A k1, k2 \in IdemKeys : (k1 # k2 /\ idem_map[k1] # "NULL") => (idem_map[k1] # idem_map[k2])

InvTerminalOutbox ==
    \A a \in Actions :
        state[a] \in {"COMPLETED", "FAILED", "REJECTED", "ROLLED_BACK"}
        => \E e \in outbox : e.action = a

PropQuarantineNoDirectReclaim ==
    [][\A a \in Actions : (state[a] = "NEEDS_RECONCILIATION") => (state'[a] \notin {"IN_FLIGHT", "QUEUED"})]_vars

PropTerminalIrreversibility ==
    [][\A a \in Actions :
        /\ (state[a] \in {"REJECTED", "ROLLED_BACK"}) => (state'[a] = state[a])
        /\ (state[a] = "COMPLETED") => (state'[a] \in {"COMPLETED", "ROLLED_BACK"})
    ]_vars

=============================================================================
