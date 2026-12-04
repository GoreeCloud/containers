package stack

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

type SupervisorReport struct {
	Samples                   int           `json:"samples"`
	ConsecutiveStoppedSamples int           `json:"consecutiveStoppedSamples"`
	RestartAttempted          bool          `json:"restartAttempted"`
	Restart                   RestartReport `json:"restart"`
	RecoveryReviewRequired    bool          `json:"recoveryReviewRequired"`
	HealthVerified            bool          `json:"healthVerified"`
	DeploymentAuthorized      bool          `json:"deploymentAuthorized"`
}

// SuperviseLocal is an explicitly enabled foreground window. It may make
// one restart attempt, only after consecutive complete bound observations.
// It never retries an uncertain observation or a failed mutation.
func SuperviseLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping string, samples, threshold int, interval time.Duration) (SupervisorReport, error) {
	if ctx == nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !localSessionName.MatchString(filepath.Base(dir)) || !imagePattern.MatchString(receipt) {
		return SupervisorReport{RecoveryReviewRequired: true}, errors.New("exact supervisor session required")
	}
	lease, e := acquireSupervisorLease(ctx, filepath.Dir(dir))
	if e != nil {
		return SupervisorReport{RecoveryReviewRequired: true}, e
	}
	defer lease.close()
	return superviseLocal(ctx, samples, threshold, interval,
		func(c context.Context) (LocalSessionReport, error) {
			if err := lease.check(); err != nil {
				return LocalSessionReport{RecoveryReviewRequired: true}, err
			}
			v, err := ManageLocal(c, dir, receipt, binary, false)
			if err == nil {
				err = lease.check()
			}
			return v, err
		},
		func(c context.Context, stoppedSet string) (RestartReport, error) {
			return restartFailedLocal(c, s, admission, pin, store, dir, receipt, binary, mapping, stoppedSet, lease.check)
		})
}
func superviseLocal(ctx context.Context, samples, threshold int, interval time.Duration, observe func(context.Context) (LocalSessionReport, error), restart func(context.Context, string) (RestartReport, error)) (SupervisorReport, error) {
	r := SupervisorReport{RecoveryReviewRequired: true}
	if ctx == nil || observe == nil || restart == nil || samples < 2 || samples > 5 || threshold < 2 || threshold > samples || interval < time.Second || interval > 5*time.Second {
		return r, errors.New("supervision requires 2–5 samples, 2–5 consecutive failures, 1–5 second interval")
	}
	expected := 0
	var receipt, failedSet string
	for i := 0; i < samples; i++ {
		if e := ctx.Err(); e != nil {
			return r, e
		}
		c, stop := context.WithTimeout(ctx, 15*time.Second)
		v, e := observe(c)
		expired := c.Err()
		stop()
		if e != nil || expired != nil || ctx.Err() != nil || !validSupervisorObservation(v) {
			return r, errors.New("supervisor observation unavailable; no restart")
		}
		if i == 0 {
			expected = v.Expected
			receipt = v.ReceiptSHA256
		} else if v.Expected != expected || v.ReceiptSHA256 != receipt {
			return r, errors.New("supervisor instance census changed")
		}
		r.Samples++
		if v.Stopped > 0 {
			if failedSet != "" && failedSet != v.stoppedSetKey {
				return r, errors.New("stopped guest set changed; no restart")
			}
			failedSet = v.stoppedSetKey
			r.ConsecutiveStoppedSamples++
		} else {
			r.ConsecutiveStoppedSamples = 0
			failedSet = ""
		}
		if r.ConsecutiveStoppedSamples >= threshold {
			if e = ctx.Err(); e != nil {
				return r, e
			}
			r.RestartAttempted = true
			r.Restart, e = restart(ctx, failedSet)
			if e != nil || !r.Restart.Restarted || r.Restart.RecoveryReviewRequired {
				return r, errors.Join(e, errors.New("one restart attempt requires review"))
			}
			r.RecoveryReviewRequired = false
			return r, nil
		}
		if i+1 < samples {
			t := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				t.Stop()
				return r, ctx.Err()
			case <-t.C:
			}
		}
	}
	if r.ConsecutiveStoppedSamples > 0 {
		return r, errors.New("stopped guest observed without restart threshold")
	}
	r.RecoveryReviewRequired = false
	return r, nil
}

func validSupervisorObservation(v LocalSessionReport) bool {
	return !(!v.ReadOnly || !v.BindingsObserved || v.Pending || v.RecoveryReviewRequired || !imagePattern.MatchString(v.ReceiptSHA256) || !imagePattern.MatchString(v.stoppedSetKey) || v.Expected < 1 || v.Expected > 4 || v.Running < 0 || v.Stopped < 0 || v.Running > v.Expected || v.Stopped > v.Expected || v.Running+v.Stopped != v.Expected)
}
