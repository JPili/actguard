package sandbox

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/log"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

const (
	temporalWorkflowName = "ActGuardActionWorkflow"
	temporalTaskQueue    = "actguard-replay"
	temporalActivityName = "ReserveEscrowActivity"
	temporalMutatedName  = "MutatedBypassEscrowActivity"
)

// TemporalReplayResult captures synchronous Temporal workflow history replay output.
type TemporalReplayResult struct {
	Replayed              bool   `json:"replayed"`
	NondeterministicError bool   `json:"nondeterministic_error"`
	Error                 string `json:"error,omitempty"`
	EventsReplayed        int    `json:"events_replayed"`
	SDK                   string `json:"sdk"`
}

func reserveEscrowActivity(_ context.Context) error {
	return nil
}

func deterministicControlPlaneWorkflow(ctx workflow.Context) error {
	ao := workflow.ActivityOptions{
		ScheduleToStartTimeout: 5 * time.Second,
		StartToCloseTimeout:    5 * time.Second,
	}
	ctx = workflow.WithActivityOptions(ctx, ao)
	return workflow.ExecuteActivity(ctx, temporalActivityName).Get(ctx, nil)
}

func mutatedNondeterministicWorkflow(ctx workflow.Context) error {
	ao := workflow.ActivityOptions{
		ScheduleToStartTimeout: 5 * time.Second,
		StartToCloseTimeout:    5 * time.Second,
	}
	ctx = workflow.WithActivityOptions(ctx, ao)
	return workflow.ExecuteActivity(ctx, temporalMutatedName).Get(ctx, nil)
}

func buildCanonicalHistory() *historypb.History {
	return &historypb.History{
		Events: []*historypb.HistoryEvent{
			{
				EventId:   1,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED,
				Attributes: &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
					WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
						WorkflowType: &commonpb.WorkflowType{Name: temporalWorkflowName},
						TaskQueue:    &taskqueuepb.TaskQueue{Name: temporalTaskQueue},
					},
				},
			},
			{
				EventId:   2,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
				Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
					WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{},
				},
			},
			{
				EventId:   3,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
			},
			{
				EventId:   4,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
				Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
					WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{},
				},
			},
			{
				EventId:   5,
				EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED,
				Attributes: &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
					ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
						ActivityId:   "5",
						ActivityType: &commonpb.ActivityType{Name: temporalActivityName},
						TaskQueue:    &taskqueuepb.TaskQueue{Name: temporalTaskQueue},
					},
				},
			},
			{
				EventId:   6,
				EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED,
				Attributes: &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
					ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{
						ScheduledEventId: 5,
					},
				},
			},
			{
				EventId:   7,
				EventType: enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED,
				Attributes: &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
					ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
						ScheduledEventId: 5,
						StartedEventId:   6,
					},
				},
			},
			{
				EventId:   8,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED,
				Attributes: &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
					WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{},
				},
			},
			{
				EventId:   9,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED,
			},
			{
				EventId:   10,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED,
				Attributes: &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
					WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
						ScheduledEventId: 8,
						StartedEventId:   9,
					},
				},
			},
			{
				EventId:   11,
				EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED,
				Attributes: &historypb.HistoryEvent_WorkflowExecutionCompletedEventAttributes{
					WorkflowExecutionCompletedEventAttributes: &historypb.WorkflowExecutionCompletedEventAttributes{
						WorkflowTaskCompletedEventId: 10,
					},
				},
			},
		},
	}
}

// RunTemporalReplay verifies a deterministic Temporal workflow via testsuite.WorkflowTestSuite
// and replays a canonical recorded history via worker.WorkflowReplayer. When injectNondeterminism
// is true, a mutated workflow definition is replayed against the recorded history to trigger
// Temporal's [TMPRL1100] non-determinism mismatch detector.
func RunTemporalReplay(_ context.Context, injectNondeterminism bool) (TemporalReplayResult, error) {
	silentLogger := log.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Synchronous in-process execution check via testsuite.WorkflowTestSuite (0 external server).
	var ts testsuite.WorkflowTestSuite
	ts.SetLogger(silentLogger)
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflowWithOptions(deterministicControlPlaneWorkflow, workflow.RegisterOptions{
		Name: temporalWorkflowName,
	})
	env.RegisterActivityWithOptions(reserveEscrowActivity, activity.RegisterOptions{
		Name: temporalActivityName,
	})
	env.ExecuteWorkflow(deterministicControlPlaneWorkflow)
	if !env.IsWorkflowCompleted() {
		return TemporalReplayResult{}, fmt.Errorf("temporal testsuite workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		return TemporalReplayResult{}, fmt.Errorf("temporal testsuite workflow error: %w", err)
	}

	// 2. Deterministic history replay via worker.WorkflowReplayer.
	history := buildCanonicalHistory()
	replayer, err := worker.NewWorkflowReplayerWithOptions(worker.WorkflowReplayerOptions{})
	if err != nil {
		return TemporalReplayResult{}, fmt.Errorf("create workflow replayer: %w", err)
	}

	if injectNondeterminism {
		replayer.RegisterWorkflowWithOptions(mutatedNondeterministicWorkflow, workflow.RegisterOptions{
			Name: temporalWorkflowName,
		})
	} else {
		replayer.RegisterWorkflowWithOptions(deterministicControlPlaneWorkflow, workflow.RegisterOptions{
			Name: temporalWorkflowName,
		})
	}

	replayErr := replayer.ReplayWorkflowHistory(silentLogger, history)
	if replayErr != nil {
		msg := replayErr.Error()
		isNonDet := strings.Contains(strings.ToLower(msg), "nondetermin") || strings.Contains(msg, "TMPRL1100")
		return TemporalReplayResult{
			Replayed:              false,
			NondeterministicError: isNonDet,
			Error:                 msg,
			EventsReplayed:        len(history.Events),
			SDK:                   "temporal-go-replayer",
		}, nil
	}

	return TemporalReplayResult{
		Replayed:              true,
		NondeterministicError: false,
		EventsReplayed:        len(history.Events),
		SDK:                   "temporal-go-replayer",
	}, nil
}
