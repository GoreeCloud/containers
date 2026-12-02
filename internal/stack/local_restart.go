package stack

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/GoreeCloud/containers/internal/ociimage"
)

type restartReview struct {
	plan, admission, mapping string
	checkInputs              func(context.Context) error
}

type RestartReport struct {
	OldReceiptSHA256       string         `json:"oldReceiptSHA256"`
	OldCleanupVerified     bool           `json:"oldCleanupVerified"`
	NewGeneration          ExerciseReport `json:"newGeneration"`
	Restarted              bool           `json:"restarted"`
	RecoveryReviewRequired bool           `json:"recoveryReviewRequired"`
	AutoRestart            bool           `json:"autoRestart"`
	DeploymentAuthorized   bool           `json:"deploymentAuthorized"`
}

// RestartFailedLocal performs at most one explicitly requested whole-stack
// restart of the original admitted plan. No new plan, automatic retry, or
// forced cleanup. Existing stop/start journals remain the recovery authority.
func RestartFailedLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping string) (RestartReport, error) {
	r := RestartReport{OldReceiptSHA256: receipt, RecoveryReviewRequired: true}
	if ctx == nil {
		return r, errors.New("context required")
	}
	_, p, _, e := LoadExercise(s, admission, pin)
	if e != nil {
		return r, e
	}
	guard := &restartReview{plan: p.PlanSHA256, admission: pin, mapping: mapping}
	guard.checkInputs = func(c context.Context) error {
		a, current, _, err := LoadExercise(s, admission, pin)
		if err != nil || current.PlanSHA256 != guard.plan {
			return errors.New("original admission unavailable")
		}
		if _, err = ociimage.OpenExistingStore(store); err != nil {
			return errors.New("original pinned data store unavailable")
		}
		for _, i := range a.Instances {
			if err = ociimage.ReviewPinnedConfig(c, i.ConfigFile, i.ConfigSHA256); err != nil {
				return errors.New("original pinned config unavailable")
			}
		}
		return c.Err()
	}
	old, e := manageLocalWithPolicy(ctx, dir, receipt, binary, localRestartStop, nil, nil, nil, guard)
	r.OldCleanupVerified = old.CleanupVerified
	if e != nil || !old.CleanupVerified || old.RecoveryReviewRequired {
		return r, errors.Join(e, errors.New("original generation cleanup not verified; review required"))
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	// The old lease is released only after verified cleanup. A competing
	// start may win the slot; normal admission refuses rather than stopping it.
	r.NewGeneration, e = StartLocal(ctx, s, admission, pin, store, filepath.Dir(dir), binary, mapping)
	if e != nil {
		return r, e
	}
	n := r.NewGeneration
	if !n.AllRunningObserved || !n.AllDelegatedEvidenceObserved || n.RecoveryReviewRequired || n.PlanSHA256 != guard.plan || n.AdmissionSHA256 != pin || n.SessionDirectory == dir || n.ReceiptSHA256 == receipt {
		return r, errors.New("fresh generation requires review")
	}
	r.Restarted = true
	r.RecoveryReviewRequired = false
	return r, nil
}
