package stack

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSupervisorOneAttempt(t *testing.T) {
	calls, mutations := 0, 0
	observe := func(context.Context) (LocalSessionReport, error) {
		calls++
		return LocalSessionReport{ReadOnly: true, BindingsObserved: true, Expected: 3, Running: 2, Stopped: 1}, nil
	}
	r, e := superviseLocal(context.Background(), 3, 2, time.Second, observe, func(context.Context) (RestartReport, error) { mutations++; return RestartReport{Restarted: true}, nil })
	if e != nil || r.RecoveryReviewRequired || !r.RestartAttempted || calls != 2 || mutations != 1 || r.HealthVerified || r.DeploymentAuthorized {
		t.Fatal(r, e, calls, mutations)
	}
}
func TestSupervisorUncertainNeverRestarts(t *testing.T) {
	calls := 0
	r, e := superviseLocal(context.Background(), 3, 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		calls++
		if calls == 2 {
			return LocalSessionReport{}, errors.New("unavailable")
		}
		return LocalSessionReport{ReadOnly: true, BindingsObserved: true, Expected: 3, Running: 2, Stopped: 1}, nil
	}, func(context.Context) (RestartReport, error) {
		t.Fatal("unexpected restart")
		return RestartReport{}, nil
	})
	if e == nil || !r.RecoveryReviewRequired || r.RestartAttempted || calls != 2 {
		t.Fatal(r, e, calls)
	}
}
func TestSupervisorCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, e := superviseLocal(ctx, 2, 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		cancel()
		return LocalSessionReport{ReadOnly: true, BindingsObserved: true, Expected: 1, Stopped: 1}, nil
	}, func(context.Context) (RestartReport, error) {
		t.Fatal("unexpected restart")
		return RestartReport{}, nil
	})
	if e == nil || r.RestartAttempted || !r.RecoveryReviewRequired {
		t.Fatal(r, e)
	}
}

func TestSupervisorNoRetryAfterFailedMutation(t *testing.T) {
	calls, attempts := 0, 0
	r, e := superviseLocal(context.Background(), 5, 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		calls++
		return LocalSessionReport{ReadOnly: true, BindingsObserved: true, Expected: 1, Stopped: 1}, nil
	}, func(context.Context) (RestartReport, error) {
		attempts++
		return RestartReport{RecoveryReviewRequired: true}, errors.New("mutation incomplete")
	})
	if e == nil || !r.RecoveryReviewRequired || !r.RestartAttempted || calls != 2 || attempts != 1 {
		t.Fatal(r, e, calls, attempts)
	}
}
func TestSupervisorHealthyDoesNotMutate(t *testing.T) {
	r, e := superviseLocal(context.Background(), 2, 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		return LocalSessionReport{ReadOnly: true, BindingsObserved: true, Expected: 3, Running: 3}, nil
	}, func(context.Context) (RestartReport, error) {
		t.Fatal("unexpected mutation")
		return RestartReport{}, nil
	})
	if e != nil || r.RecoveryReviewRequired || r.RestartAttempted || r.Samples != 2 {
		t.Fatal(r, e)
	}
}
