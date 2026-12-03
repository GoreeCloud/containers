package stack

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

// ContinuousEvent is a bounded NDJSON event. Receipt paths remain local
// operational evidence, not public identifiers or a durable checkpoint.
type ContinuousEvent struct {
	Phase                  string `json:"phase"`
	CheckpointSHA256       string `json:"checkpointSHA256,omitempty"`
	SessionDirectory       string `json:"sessionDirectory"`
	ReceiptSHA256          string `json:"receiptSHA256"`
	Samples                int    `json:"samples"`
	Restarts               int    `json:"restarts"`
	Running                int    `json:"running"`
	Stopped                int    `json:"stopped"`
	RecoveryReviewRequired bool   `json:"recoveryReviewRequired"`
	HealthVerified         bool   `json:"healthVerified"`
	DeploymentAuthorized   bool   `json:"deploymentAuthorized"`
}

type supervisorGeneration struct{ dir, receipt string }
type continuousObserve func(context.Context, supervisorGeneration) (LocalSessionReport, error)
type continuousRestart func(context.Context, supervisorGeneration, string) (RestartReport, error)
type continuousWait func(context.Context, time.Duration) error

// SuperviseContinuousLocal monitors one explicitly pinned session, following
// only verified replacements it starts. Existing durable budget and session
// leases govern every mutation. No discovery, implicit adoption or daemon.
func SuperviseContinuousLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping string, threshold int, interval time.Duration, emit func(ContinuousEvent) error) error {
	return superviseContinuousLocal(ctx, s, admission, pin, store, dir, receipt, binary, mapping, "", threshold, interval, emit)
}

// ResumeContinuousLocal requires an independently retained checkpoint.
// Review is the first observation under the same exclusive supervisor lease.
func ResumeContinuousLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping, checkpoint string, threshold int, interval time.Duration, emit func(ContinuousEvent) error) error {
	if !imagePattern.MatchString(checkpoint) {
		return errors.New("exact supervisor checkpoint pin required")
	}
	return superviseContinuousLocal(ctx, s, admission, pin, store, dir, receipt, binary, mapping, checkpoint, threshold, interval, emit)
}
func superviseContinuousLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping, checkpoint string, threshold int, interval time.Duration, emit func(ContinuousEvent) error) error {
	a, p, _, e := LoadExercise(s, admission, pin)
	if e != nil {
		return e
	}
	if a.SupervisorPolicy == nil {
		return errors.New("continuous supervision requires pinned supervisorPolicy")
	}
	if _, e = privateExerciseDir(filepath.Dir(dir)); e != nil {
		return e
	}
	if ctx == nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !imagePattern.MatchString(receipt) || !localSessionName.MatchString(filepath.Base(dir)) {
		return errors.New("invalid initial session")
	}
	lease, e := acquireSupervisorLease(ctx, filepath.Dir(dir))
	if e != nil {
		return e
	}
	defer lease.close()
	firstCheckpoint := checkpoint
	return superviseContinuous(ctx, supervisorGeneration{dir, receipt}, p.PlanSHA256, pin, p.InstanceCount, a.SupervisorPolicy.MaxAttempts, threshold, interval,
		func(c context.Context, g supervisorGeneration) (LocalSessionReport, error) {
			// Revalidate the pinned admission on every observation; bind it to
			// the exact live receipt while the existing leases are held.
			if err := lease.check(); err != nil {
				return LocalSessionReport{RecoveryReviewRequired: true}, err
			}
			current, cp, _, err := LoadExercise(s, admission, pin)
			if err != nil || cp.PlanSHA256 != p.PlanSHA256 || current.SupervisorPolicy == nil || *current.SupervisorPolicy != *a.SupervisorPolicy {
				return LocalSessionReport{RecoveryReviewRequired: true}, errors.New("supervisor admission changed")
			}
			action := localSupervisorStatus
			if firstCheckpoint != "" {
				action = localSupervisorRecoveryReview
			}
			v, err := manageLocalWithPolicy(c, g.dir, g.receipt, binary, action, nil, nil, nil, &restartReview{plan: p.PlanSHA256, admission: pin, mapping: mapping, checkpointPin: firstCheckpoint})
			if err == nil && firstCheckpoint != "" {
				if err = validateResumeObservation(v, g.receipt, firstCheckpoint, p.InstanceCount); err == nil {
					firstCheckpoint = ""
				}
			}
			if err == nil {
				err = lease.check()
			}
			return v, err
		},
		func(c context.Context, g supervisorGeneration, failed string) (RestartReport, error) {
			return restartFailedLocal(c, s, admission, pin, store, g.dir, g.receipt, binary, mapping, failed, lease.check)
		}, func(c context.Context, d time.Duration) error {
			if err := lease.check(); err != nil {
				return err
			}
			return waitContinuous(c, d)
		}, func(ev ContinuousEvent) error {
			if err := lease.check(); err != nil {
				return err
			}
			return emit(ev)
		})
}
func waitContinuous(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
func superviseContinuous(ctx context.Context, g supervisorGeneration, plan, admission string, expected, limit, threshold int, interval time.Duration, observe continuousObserve, restart continuousRestart, wait continuousWait, emit func(ContinuousEvent) error) error {
	if ctx == nil || observe == nil || restart == nil || wait == nil || emit == nil || !filepath.IsAbs(g.dir) || filepath.Clean(g.dir) != g.dir || !localSessionName.MatchString(filepath.Base(g.dir)) || !imagePattern.MatchString(g.receipt) || !imagePattern.MatchString(plan) || !imagePattern.MatchString(admission) || expected < 1 || expected > 4 || limit < 1 || limit > supervisorBudgetLimit || threshold < 2 || threshold > 5 || interval < time.Second || interval > 5*time.Second {
		return errors.New("invalid continuous supervision admission")
	}
	parent := filepath.Dir(g.dir)
	seen := map[string]bool{g.receipt: true}
	dirs := map[string]bool{g.dir: true}
	samples, restarts, consecutive := 0, 0, 0
	running, stopped := 0, 0
	var failed, checkpoint string
	knownHealthy := false
	event := func(phase string, review bool) error {
		return emit(ContinuousEvent{Phase: phase, CheckpointSHA256: checkpoint, SessionDirectory: g.dir, ReceiptSHA256: g.receipt, Samples: samples, Restarts: restarts, Running: running, Stopped: stopped, RecoveryReviewRequired: review})
	}
	fail := func(e error) error { return errors.Join(e, event("review-required", true)) }
	for {
		if e := ctx.Err(); e != nil {
			if knownHealthy {
				return event("monitor-ended", false)
			}
			return fail(e)
		}
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		v, e := observe(c, g)
		expired := c.Err()
		cancel()
		if e != nil || expired != nil || ctx.Err() != nil || !validSupervisorObservation(v) || v.ReceiptSHA256 != g.receipt || v.Expected != expected {
			return fail(errors.Join(e, expired, errors.New("continuous observation unavailable or changed")))
		}
		checkpoint = v.SupervisorCheckpointSHA256
		samples++
		running, stopped = v.Running, v.Stopped
		knownHealthy = stopped == 0
		if knownHealthy {
			consecutive = 0
			failed = ""
		} else {
			if failed != "" && failed != v.stoppedSetKey {
				return fail(errors.New("continuous stopped set changed; no restart"))
			}
			failed = v.stoppedSetKey
			consecutive++
		}
		if e = event("observed", !knownHealthy); e != nil {
			return e
		}
		if consecutive >= threshold {
			if e = ctx.Err(); e != nil {
				return fail(e)
			}
			if restarts >= limit {
				return fail(errors.New("continuous restart budget exhausted; manual recovery review required"))
			}
			if e = event("restart-requested", true); e != nil {
				return e
			}
			c, cancel := context.WithTimeout(ctx, 90*time.Second)
			r, e := restart(c, g, failed)
			expired := c.Err()
			cancel()
			// Only the typed pre-mutation cooldown refusal may be retried. All
			// other errors or incomplete mutations stop the supervisor.
			if errors.Is(e, errSupervisorCooldown) && expired == nil && ctx.Err() == nil && !r.PreparationVerified && !r.OldCleanupVerified && !r.Restarted && r.NewGeneration.SessionDirectory == "" {
				consecutive = 0
				if e = event("cooldown-deferred", true); e != nil {
					return e
				}
			} else {
				n := r.NewGeneration
				if e != nil || expired != nil || ctx.Err() != nil || !r.Restarted || r.RecoveryReviewRequired || !r.PreparationVerified || !r.OldCleanupVerified || r.OldReceiptSHA256 != g.receipt || !n.AllRunningObserved || !n.AllDelegatedEvidenceObserved || n.RecoveryReviewRequired || n.PlanSHA256 != plan || n.AdmissionSHA256 != admission || !imagePattern.MatchString(n.ReceiptSHA256) || seen[n.ReceiptSHA256] || dirs[n.SessionDirectory] || filepath.Dir(n.SessionDirectory) != parent || !localSessionName.MatchString(filepath.Base(n.SessionDirectory)) {
					return fail(errors.Join(e, expired, errors.New("continuous restart requires review")))
				}
				g = supervisorGeneration{n.SessionDirectory, n.ReceiptSHA256}
				checkpoint = ""
				seen[g.receipt] = true
				dirs[g.dir] = true
				restarts++
				consecutive = 0
				failed = ""
				running, stopped = expected, 0
				knownHealthy = true
				if e = event("generation-replaced", false); e != nil {
					return e
				}
			}
		}
		if e = wait(ctx, interval); e != nil {
			if ctx.Err() != nil && knownHealthy {
				return event("monitor-ended", false)
			}
			return fail(e)
		}
	}
}

func validateResumeObservation(v LocalSessionReport, receipt, checkpoint string, expected int) error {
	if !imagePattern.MatchString(checkpoint) || !validSupervisorObservation(v) || v.ReceiptSHA256 != receipt || v.SupervisorCheckpointSHA256 != checkpoint || v.Expected != expected || v.Running != expected || v.Stopped != 0 {
		return errors.New("supervisor checkpoint recovery observation refused")
	}
	return nil
}
