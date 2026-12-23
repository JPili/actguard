package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type fuzzTrackedLease struct {
	owner   string
	attempt int32
}

type fuzzTrackedAction struct {
	id        string
	lastState string
	leases    []fuzzTrackedLease
}

func assertTerminalTransitionInvariant(t *testing.T, ta *fuzzTrackedAction, curState string) {
	t.Helper()
	switch ta.lastState {
	case StateRejected, StateRolledBack, StateFailed:
		if curState != ta.lastState {
			t.Fatalf("terminal irreversibility violated on %s: prev=%s cur=%s", ta.id, ta.lastState, curState)
		}
	case StateCompleted:
		if curState != StateCompleted && curState != StateRolledBack {
			t.Fatalf("completed transition violated on %s: prev=%s cur=%s", ta.id, ta.lastState, curState)
		}
	case StateNeedsReconciliation:
		if curState == StateInFlight || curState == StateQueued {
			t.Fatalf("quarantine reclaim violated on %s: prev=%s cur=%s", ta.id, ta.lastState, curState)
		}
	}
	ta.lastState = curState
}

func FuzzMemStoreTransitions(f *testing.F) {
	// Seed sequences covering submit/dedup, 4-eyes violation, approve/reject, claim, reap, stale complete, reconcile, rollback.
	f.Add([]byte{0, 0, 0, 1, 0, 0, 1, 0, 1, 3, 0, 0, 6, 0, 1, 6, 0, 0, 9, 0, 0, 9, 0, 0})
	f.Add([]byte{0, 1, 4, 5, 0, 0, 6, 0, 1, 8, 0, 0, 9, 0, 0})
	f.Add([]byte{0, 2, 8, 5, 0, 0, 8, 0, 1})
	f.Add([]byte{0, 3, 0, 2, 0, 1, 4, 0, 0, 9, 0, 0})
	f.Add([]byte{0, 4, 4, 4, 0, 0, 7, 0, 0, 6, 0, 0})

	f.Fuzz(func(t *testing.T, ops []byte) {
		s := NewMemStore()
		ctx := context.Background()

		actors := []string{"alice", "bob", "carol", ""}
		workers := []string{"worker-1", "worker-2", "worker-3"}
		idemKeys := []string{"k0", "k1", "k2", "k3", "k4", "k5"}

		var actions []*fuzzTrackedAction
		byID := make(map[string]*fuzzTrackedAction)
		idemToID := make(map[string]string)

		maxSteps := 64
		for step := 0; step*3+2 < len(ops) && step < maxSteps; step++ {
			opcode := ops[step*3] % 10
			arg1 := ops[step*3+1]
			arg2 := ops[step*3+2]

			switch opcode {
			case 0: // SubmitAction (including idempotent dedup and start_in_flight for READ_AUTO)
				key := idemKeys[int(arg1)%len(idemKeys)]
				req := actors[int(arg2)%3] // non-empty requester
				mode := int(arg2>>2) % 3
				var tier string
				var reqApproval, startInFlight bool
				switch mode {
				case 0:
					tier = RiskWriteApprovalRequired
					reqApproval = true
				case 1:
					tier = RiskReadAuto
				default:
					tier = RiskReadAuto
					startInFlight = true
				}
				owner := workers[int(arg1)%len(workers)]

				act, dedup, err := s.SubmitAction(ctx, SubmitActionInput{
					IdempotencyKey:  key,
					ActionType:      "orders.lookup",
					TargetResource:  "res-" + key,
					PayloadJSON:     json.RawMessage(`{"fuzz":true}`),
					RequireApproval: reqApproval,
					RiskTier:        tier,
					RequesterID:     req,
					StartInFlight:   startInFlight,
					LeaseOwner:      owner,
					LeaseTTL:        30 * time.Second,
				})
				if err != nil {
					t.Fatalf("SubmitAction unexpected error: %v", err)
				}
				if prevID, seen := idemToID[key]; seen {
					if !dedup || act.ID != prevID {
						t.Fatalf("idempotency violation for key %q: dedup=%v got=%s want=%s", key, dedup, act.ID, prevID)
					}
				} else {
					if dedup {
						t.Fatalf("new key %q unexpectedly deduplicated", key)
					}
					idemToID[key] = act.ID
					ta := &fuzzTrackedAction{id: act.ID, lastState: act.State}
					if act.State == StateInFlight {
						if act.LeaseOwner == nil || act.AttemptCount != 1 {
							t.Fatalf("StartInFlight missing lease owner or attempt=1: %+v", act)
						}
						ta.leases = append(ta.leases, fuzzTrackedLease{owner: *act.LeaseOwner, attempt: act.AttemptCount})
					}
					actions = append(actions, ta)
					byID[act.ID] = ta
				}

			case 1: // ApproveAction
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				approver := actors[int(arg2)%len(actors)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				updated, err := s.ApproveAction(ctx, ta.id, approver, "fuzz-approve", "")
				if approver == "" {
					if !errors.Is(err, ErrFourEyesViolation) {
						t.Fatalf("expected ErrFourEyesViolation for empty approver, got %v", err)
					}
				} else if before.State != StatePendingApproval {
					if !errors.Is(err, ErrInvalidStateTransition) {
						t.Fatalf("expected ErrInvalidStateTransition approving state %s, got %v", before.State, err)
					}
				} else if approver == before.RequesterID {
					if !errors.Is(err, ErrFourEyesViolation) {
						t.Fatalf("expected ErrFourEyesViolation for self-approval by %q, got %v", approver, err)
					}
				} else {
					if err != nil || updated.State != StateApproved || updated.ApproverID == nil || *updated.ApproverID != approver {
						t.Fatalf("ApproveAction failed: updated=%+v err=%v", updated, err)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				}

			case 2: // RejectAction
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				approver := actors[int(arg2)%len(actors)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				updated, err := s.RejectAction(ctx, ta.id, approver, "fuzz-reject", "")
				if approver == "" {
					if !errors.Is(err, ErrFourEyesViolation) {
						t.Fatalf("expected ErrFourEyesViolation for empty rejector, got %v", err)
					}
				} else if before.State != StatePendingApproval {
					if !errors.Is(err, ErrInvalidStateTransition) {
						t.Fatalf("expected ErrInvalidStateTransition rejecting state %s, got %v", before.State, err)
					}
				} else if approver == before.RequesterID {
					if !errors.Is(err, ErrFourEyesViolation) {
						t.Fatalf("expected ErrFourEyesViolation for self-rejection by %q, got %v", approver, err)
					}
				} else {
					if err != nil || updated.State != StateRejected || updated.ApproverID == nil || *updated.ApproverID != approver {
						t.Fatalf("RejectAction failed: updated=%+v err=%v", updated, err)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				}

			case 3: // ClaimRunnable
				worker := workers[int(arg1)%len(workers)]
				claimed, err := s.ClaimRunnable(ctx, worker, 30*time.Second)
				if err == nil {
					if claimed.State != StateInFlight || claimed.LeaseOwner == nil || *claimed.LeaseOwner != worker || claimed.AttemptCount < 1 {
						t.Fatalf("ClaimRunnable returned invalid lease state: %+v", claimed)
					}
					if ta, ok := byID[claimed.ID]; ok {
						assertTerminalTransitionInvariant(t, ta, claimed.State)
						ta.leases = append(ta.leases, fuzzTrackedLease{owner: worker, attempt: claimed.AttemptCount})
					}
				} else if !errors.Is(err, ErrNoRunnableAction) {
					t.Fatalf("ClaimRunnable unexpected error: %v", err)
				}

			case 4: // ClaimActionByID
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				worker := workers[int(arg2)%len(workers)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				claimed, err := s.ClaimActionByID(ctx, ta.id, worker, 30*time.Second)
				if before.State == StateQueued || before.State == StateApproved {
					if err != nil || claimed.State != StateInFlight || claimed.AttemptCount != before.AttemptCount+1 {
						t.Fatalf("ClaimActionByID failed on runnable %s: claimed=%+v err=%v", before.State, claimed, err)
					}
					assertTerminalTransitionInvariant(t, ta, claimed.State)
					ta.leases = append(ta.leases, fuzzTrackedLease{owner: worker, attempt: claimed.AttemptCount})
				} else if !errors.Is(err, ErrNoRunnableAction) {
					t.Fatalf("expected ErrNoRunnableAction claiming %s, got %v", before.State, err)
				}

			case 5: // ExpireLeaseForTest + ReapExpiredLeases
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				expErr := s.ExpireLeaseForTest(ctx, ta.id, time.Now().UTC().Add(-time.Minute))
				if before.State != StateInFlight {
					if !errors.Is(expErr, ErrInvalidStateTransition) {
						t.Fatalf("expected ErrInvalidStateTransition expiring %s, got %v", before.State, expErr)
					}
					continue
				}
				if expErr != nil {
					t.Fatalf("ExpireLeaseForTest failed on IN_FLIGHT action: %v", expErr)
				}
				reaped, rerr := s.ReapExpiredLeases(ctx, "fuzz-reaper")
				if rerr != nil || reaped < 1 {
					t.Fatalf("ReapExpiredLeases expected >=1 reaped, got %d err=%v", reaped, rerr)
				}
				after, _, err := s.GetAction(ctx, ta.id)
				if err != nil || after.State != StateNeedsReconciliation || after.LeaseOwner != nil {
					t.Fatalf("expected NEEDS_RECONCILIATION with cleared lease after reap, got %+v err=%v", after, err)
				}
				assertTerminalTransitionInvariant(t, ta, after.State)

			case 6: // CompleteAction (both live and stale (leaseOwner, attemptCount))
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				tryStale := (arg2 & 1) == 1
				var owner string
				var att int32
				if tryStale {
					if len(ta.leases) > 0 && (arg2&2) == 0 {
						// Use a tracked lease with wrong attempt or wrong owner to test fencing.
						last := ta.leases[len(ta.leases)-1]
						owner = last.owner + "-stale"
						att = last.attempt
					} else {
						owner = workers[0]
						att = before.AttemptCount + 1
					}
				} else if before.LeaseOwner != nil {
					owner = *before.LeaseOwner
					att = before.AttemptCount
				} else if len(ta.leases) > 0 {
					// Replay last known lease after action is no longer IN_FLIGHT.
					last := ta.leases[len(ta.leases)-1]
					owner = last.owner
					att = last.attempt
				} else {
					owner = workers[0]
					att = 1
				}

				updated, cerr := s.CompleteAction(ctx, CompleteInput{
					ActionID:     ta.id,
					LeaseOwner:   owner,
					AttemptCount: att,
				})
				liveMatch := before.State == StateInFlight && before.LeaseOwner != nil && *before.LeaseOwner == owner && before.AttemptCount == att
				if liveMatch {
					if cerr != nil || updated.State != StateCompleted || updated.LeaseOwner != nil {
						t.Fatalf("live CompleteAction failed: updated=%+v err=%v", updated, cerr)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				} else if !errors.Is(cerr, ErrLeaseLost) {
					t.Fatalf("expected ErrLeaseLost on stale/non-inflight CompleteAction (state=%s), got %v", before.State, cerr)
				}

			case 7: // FailAction (both live and stale (leaseOwner, attemptCount))
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				tryStale := (arg2 & 1) == 1
				var owner string
				var att int32
				if tryStale {
					owner = "stale-worker"
					att = before.AttemptCount
				} else if before.LeaseOwner != nil {
					owner = *before.LeaseOwner
					att = before.AttemptCount
				} else if len(ta.leases) > 0 {
					last := ta.leases[len(ta.leases)-1]
					owner = last.owner
					att = last.attempt
				} else {
					owner = workers[0]
					att = 1
				}

				updated, ferr := s.FailAction(ctx, FailInput{
					ActionID:     ta.id,
					LeaseOwner:   owner,
					AttemptCount: att,
					LastError:    "fuzz_failure",
				})
				liveMatch := before.State == StateInFlight && before.LeaseOwner != nil && *before.LeaseOwner == owner && before.AttemptCount == att
				if liveMatch {
					if ferr != nil || updated.State != StateFailed || updated.LeaseOwner != nil {
						t.Fatalf("live FailAction failed: updated=%+v err=%v", updated, ferr)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				} else if !errors.Is(ferr, ErrLeaseLost) {
					t.Fatalf("expected ErrLeaseLost on stale/non-inflight FailAction (state=%s), got %v", before.State, ferr)
				}

			case 8: // ReconcileAction
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				resolution := ReconcileCommitExternal
				wantState := StateCompleted
				if arg2%2 == 1 {
					resolution = ReconcileAbortSafe
					wantState = StateRolledBack
				}
				updated, rerr := s.ReconcileAction(ctx, ta.id, resolution, "ext_fuzz", "operator", "")
				if before.State == StateNeedsReconciliation {
					if rerr != nil || updated.State != wantState {
						t.Fatalf("ReconcileAction failed: updated=%+v err=%v want=%s", updated, rerr, wantState)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				} else if !errors.Is(rerr, ErrInvalidStateTransition) {
					t.Fatalf("expected ErrInvalidStateTransition reconciling state %s, got %v", before.State, rerr)
				}

			case 9: // RollbackAction
				if len(actions) == 0 {
					continue
				}
				ta := actions[int(arg1)%len(actions)]
				before, _, err := s.GetAction(ctx, ta.id)
				if err != nil {
					t.Fatalf("GetAction error: %v", err)
				}
				assertTerminalTransitionInvariant(t, ta, before.State)
				updated, rerr := s.RollbackAction(ctx, ta.id, "operator", "fuzz-rollback", "")
				switch before.State {
				case StateRolledBack:
					if !errors.Is(rerr, ErrAlreadyRolledBack) {
						t.Fatalf("expected ErrAlreadyRolledBack on second rollback, got %v", rerr)
					}
				case StateCompleted, StateNeedsReconciliation:
					if rerr != nil || updated.State != StateRolledBack {
						t.Fatalf("RollbackAction failed from %s: updated=%+v err=%v", before.State, updated, rerr)
					}
					assertTerminalTransitionInvariant(t, ta, updated.State)
				default:
					if !errors.Is(rerr, ErrInvalidStateTransition) {
						t.Fatalf("expected ErrInvalidStateTransition rolling back %s, got %v", before.State, rerr)
					}
				}
			}
		}

		// Global post-run invariant checks matching ActGuard.tla.
		snap, err := s.GetSnapshot(ctx, 200)
		if err != nil {
			t.Fatalf("GetSnapshot error: %v", err)
		}
		outboxByAgg := make(map[string]bool, len(snap.OutboxEvents))
		for _, evt := range snap.OutboxEvents {
			outboxByAgg[evt.AggregateID] = true
		}

		for _, ta := range actions {
			a, _, err := s.GetAction(ctx, ta.id)
			if err != nil {
				t.Fatalf("GetAction final check error: %v", err)
			}
			assertTerminalTransitionInvariant(t, ta, a.State)
			if a.ApproverID != nil && *a.ApproverID == a.RequesterID {
				t.Fatalf("four-eyes violation on action %s: requester=%s approver=%s", a.ID, a.RequesterID, *a.ApproverID)
			}
			if a.RiskTier == RiskWriteApprovalRequired {
				switch a.State {
				case StateApproved, StateInFlight, StateCompleted, StateFailed, StateNeedsReconciliation, StateRolledBack:
					if a.ApproverID == nil || *a.ApproverID == a.RequesterID {
						t.Fatalf("write approval gate violated on %s in state %s", a.ID, a.State)
					}
				}
			}
			isInFlight := a.State == StateInFlight
			hasLease := a.LeaseOwner != nil && a.AttemptCount >= 1
			if isInFlight != hasLease {
				t.Fatalf("lease fencing invariant violated on %s: state=%s owner=%v attempt=%d", a.ID, a.State, a.LeaseOwner, a.AttemptCount)
			}
			switch a.State {
			case StateCompleted, StateFailed, StateRejected, StateRolledBack:
				if !outboxByAgg[a.ID] {
					t.Fatalf("terminal action %s in state %s missing outbox event", a.ID, a.State)
				}
			}
		}
	})
}
