package stack

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestContinuousSupervisorFollowsVerifiedReplacement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := supervisorGeneration{"/private/stack-exercise-1", testSupervisorPin}
	b := supervisorGeneration{"/private/stack-exercise-2", "sha256:" + strings.Repeat("b", 64)}
	calls, attempts := 0, 0
	var phases []string
	err := superviseContinuous(ctx, a, testSupervisorPin, testSupervisorPin, 1, 2, 2, time.Second, func(_ context.Context, g supervisorGeneration) (LocalSessionReport, error) {
		calls++
		v := LocalSessionReport{ReceiptSHA256: g.receipt, ReadOnly: true, BindingsObserved: true, Expected: 1, Stopped: 1, stoppedSetKey: failureSetKey(g.receipt, []string{"fixture"})}
		if g == b {
			v.Stopped = 0
			v.Running = 1
		}
		return v, nil
	}, func(_ context.Context, g supervisorGeneration, _ string) (RestartReport, error) {
		attempts++
		if g != a {
			t.Fatal("unexpected restart")
		}
		if attempts == 1 {
			return RestartReport{RecoveryReviewRequired: true}, errSupervisorCooldown
		}
		return RestartReport{OldReceiptSHA256: a.receipt, Restarted: true, PreparationVerified: true, OldCleanupVerified: true, NewGeneration: ExerciseReport{ExerciseReview: ExerciseReview{PlanSHA256: testSupervisorPin, AdmissionSHA256: testSupervisorPin}, SessionDirectory: b.dir, ReceiptSHA256: b.receipt, AllRunningObserved: true, AllDelegatedEvidenceObserved: true}}, nil
	}, func(context.Context, time.Duration) error {
		if calls >= 5 {
			cancel()
			return ctx.Err()
		}
		return nil
	}, func(e ContinuousEvent) error { phases = append(phases, e.Phase); return nil })
	if err != nil || attempts != 2 || calls != 5 || !strings.Contains(strings.Join(phases, ","), "cooldown-deferred") || phases[len(phases)-1] != "monitor-ended" {
		t.Fatal(err, calls, attempts, phases)
	}
}
func TestContinuousSupervisorRefusesUnknownAndFailedMutation(t *testing.T) {
	for _, kind := range []string{"wrong-receipt", "changing-set", "failed-restart", "cooldown-with-mutation", "bad-replacement"} {
		t.Run(kind, func(t *testing.T) {
			a := supervisorGeneration{"/private/stack-exercise-1", testSupervisorPin}
			calls, attempts := 0, 0
			err := superviseContinuous(context.Background(), a, testSupervisorPin, testSupervisorPin, 1, 2, 2, time.Second, func(_ context.Context, g supervisorGeneration) (LocalSessionReport, error) {
				calls++
				if calls > 4 {
					t.Fatal("unexpected retry")
				}
				v := LocalSessionReport{ReceiptSHA256: g.receipt, ReadOnly: true, BindingsObserved: true, Expected: 1, Stopped: 1, stoppedSetKey: failureSetKey(g.receipt, []string{"fixture"})}
				if kind == "wrong-receipt" {
					v.ReceiptSHA256 = "sha256:" + strings.Repeat("b", 64)
				}
				if kind == "changing-set" && calls == 2 {
					v.stoppedSetKey = failureSetKey(g.receipt, []string{"changed"})
				}
				return v, nil
			}, func(context.Context, supervisorGeneration, string) (RestartReport, error) {
				attempts++
				switch kind {
				case "cooldown-with-mutation":
					return RestartReport{PreparationVerified: true}, errSupervisorCooldown
				case "bad-replacement":
					return RestartReport{Restarted: true, PreparationVerified: true, OldCleanupVerified: true}, nil
				default:
					return RestartReport{}, errors.New("failed")
				}
			}, func(context.Context, time.Duration) error { return nil }, func(ContinuousEvent) error { return nil })
			if err == nil || attempts > 1 || (kind == "wrong-receipt" || kind == "changing-set") && attempts != 0 {
				t.Fatal(err, calls, attempts)
			}
		})
	}
}
func TestContinuousSupervisorOutputFailureStopsMutation(t *testing.T) {
	a := supervisorGeneration{"/private/stack-exercise-1", testSupervisorPin}
	err := superviseContinuous(context.Background(), a, testSupervisorPin, testSupervisorPin, 1, 2, 2, time.Second, func(_ context.Context, g supervisorGeneration) (LocalSessionReport, error) {
		return LocalSessionReport{ReceiptSHA256: g.receipt, ReadOnly: true, BindingsObserved: true, Expected: 1, Stopped: 1, stoppedSetKey: failureSetKey(g.receipt, []string{"fixture"})}, nil
	}, func(context.Context, supervisorGeneration, string) (RestartReport, error) {
		t.Fatal("mutation after output failure")
		return RestartReport{}, nil
	}, func(context.Context, time.Duration) error { return nil }, func(e ContinuousEvent) error {
		if e.Phase == "restart-requested" {
			return errors.New("output unavailable")
		}
		return nil
	})
	if err == nil {
		t.Fatal("output failure ignored")
	}
}

func TestContinuousSupervisorAdmissionBinding(t *testing.T) {
	other := "sha256:" + strings.Repeat("b", 64)
	rec := localReceipt{PlanSHA256: testSupervisorPin, AdmissionSHA256: other, Mapping: mappingReference{Store: "/private/leases"}}
	good := restartReview{plan: testSupervisorPin, admission: other, mapping: "/private/leases"}
	if e := matchSupervisorAdmission(rec, &good); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []*restartReview{nil, {plan: other, admission: other, mapping: good.mapping}, {plan: good.plan, admission: good.plan, mapping: good.mapping}, {plan: good.plan, admission: other, mapping: "/private/other"}} {
		if e := matchSupervisorAdmission(rec, bad); e == nil {
			t.Fatal("mismatched admission")
		}
	}
}

func TestResumeSupervisorObservation(t *testing.T) {
	p := testSupervisorPin
	v := LocalSessionReport{ReadOnly: true, BindingsObserved: true, ReceiptSHA256: p, SupervisorCheckpointSHA256: p, Expected: 2, Running: 2, stoppedSetKey: failureSetKey(p, nil)}
	// failureSetKey requires nonempty IDs in some versions; use a valid
	// digest for this synthetic already validated observation.
	v.stoppedSetKey = p
	if e := validateResumeObservation(v, p, p, 2); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"wrong-checkpoint", "wrong-receipt", "stopped", "pending", "uncertain", "wrong-count"} {
		t.Run(kind, func(t *testing.T) {
			x := v
			switch kind {
			case "wrong-checkpoint":
				x.SupervisorCheckpointSHA256 = ""
			case "wrong-receipt":
				x.ReceiptSHA256 = "sha256:" + strings.Repeat("b", 64)
			case "stopped":
				x.Running = 1
				x.Stopped = 1
			case "pending":
				x.Pending = true
			case "uncertain":
				x.RecoveryReviewRequired = true
			case "wrong-count":
				x.Expected = 1
				x.Running = 1
			}
			if e := validateResumeObservation(x, p, p, 2); e == nil {
				t.Fatal("unsafe recovery admitted")
			}
		})
	}
}
