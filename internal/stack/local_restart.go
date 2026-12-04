package stack

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/bundle"
	"os"
	"path/filepath"

	"github.com/GoreeCloud/containers/internal/ociimage"
)

type restartReview struct {
	plan, admission, mapping string
	checkInputs              func(context.Context) error
	expectedStoppedSet       string
	budgetUsed               int
	policy                   *SupervisorPolicy
	checkpointPin            string
	checkSupervisor          func() error
}

type RestartReport struct {
	OldReceiptSHA256          string         `json:"oldReceiptSHA256"`
	PreparationVerified       bool           `json:"preparationVerified"`
	OldCleanupVerified        bool           `json:"oldCleanupVerified"`
	NewGeneration             ExerciseReport `json:"newGeneration"`
	Restarted                 bool           `json:"restarted"`
	RecoveryReviewRequired    bool           `json:"recoveryReviewRequired"`
	AutoRestart               bool           `json:"autoRestart"`
	SupervisorBudgetUsed      int            `json:"supervisorBudgetUsed,omitempty"`
	SupervisorBudgetLimit     int            `json:"supervisorBudgetLimit,omitempty"`
	SupervisorCooldownSeconds int            `json:"supervisorCooldownSeconds,omitempty"`
	DeploymentAuthorized      bool           `json:"deploymentAuthorized"`
}

// RestartFailedLocal performs at most one explicitly requested whole-stack
// restart of the original admitted plan. No new plan, automatic retry, or
// forced cleanup. Existing stop/start journals remain the recovery authority.
func RestartFailedLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping string) (RestartReport, error) {
	return restartFailedLocal(ctx, s, admission, pin, store, dir, receipt, binary, mapping, "", nil)
}

func restartFailedLocal(ctx context.Context, s Spec, admission, pin, store, dir, receipt, binary, mapping, expectedStoppedSet string, supervisorCheck func() error) (RestartReport, error) {
	r := RestartReport{OldReceiptSHA256: receipt, RecoveryReviewRequired: true}
	if ctx == nil {
		return r, errors.New("context required")
	}
	if expectedStoppedSet != "" {
		if supervisorCheck == nil {
			return r, errors.New("exclusive supervisor lease required")
		}
		if e := supervisorCheck(); e != nil {
			return r, e
		}
	}
	admitted, p, _, e := LoadExercise(s, admission, pin)
	if e != nil {
		return r, e
	}
	guard := &restartReview{plan: p.PlanSHA256, admission: pin, mapping: mapping, expectedStoppedSet: expectedStoppedSet, policy: admitted.SupervisorPolicy, checkSupervisor: supervisorCheck}
	guard.checkInputs = func(c context.Context) error {
		a, current, _, err := LoadExercise(s, admission, pin)
		if err != nil || current.PlanSHA256 != guard.plan {
			return errors.New("original admission unavailable")
		}
		content, err := ociimage.OpenExistingStore(store)
		if err != nil {
			return errors.New("original pinned data store unavailable")
		}
		// Prepare all bundles using the same admission pipeline before any
		// signal. The fresh scratch is inside the exact leased old session.
		parent, e := privateExerciseDir(dir)
		if e != nil {
			return e
		}
		scratch, e := os.MkdirTemp(dir, "restart-preparation-")
		if e != nil {
			return e
		}
		root, e := os.OpenRoot(dir)
		if e != nil {
			return e
		}
		defer root.Close()
		info, e := privateExerciseDir(scratch)
		if e != nil {
			return e
		}
		anchor, e := root.Stat(".")
		if e != nil || !os.SameFile(parent, anchor) {
			return errors.New("restart preparation parent changed")
		}
		input := map[string]ExerciseInput{}
		for _, i := range a.Instances {
			input[i.ID] = i
		}
		uids, gids := map[uint32]bool{}, map[uint32]bool{}
		for _, w := range current.StartWaves {
			for _, i := range w.Instances {
				in := input[i.ID]
				if err = ociimage.ReviewPinnedConfig(c, in.ConfigFile, in.ConfigSHA256); err != nil {
					return errors.New("original pinned config unavailable")
				}
				b, err := content.PrepareDelegatedBundle(c, i.ImageDigest, in.ManifestSize, in.ConfigFile, in.ConfigSHA256, in.EntrypointSHA256, scratch, in.Whiteouts)
				if err != nil {
					return errors.New("restart preparation failed; original session preserved")
				}
				spec, err := bundle.Load(b.Directory)
				if err != nil {
					return err
				}
				u, g, err := checkExerciseBundle(spec, i)
				if err != nil {
					return err
				}
				if uids[u] || gids[g] {
					return errors.New("restart preparation mapping collision")
				}
				uids[u], gids[g] = true, true
			}
		}
		// Remove only this successfully verified, newly created scratch tree.
		now, e := root.Lstat(filepath.Base(scratch))
		if e != nil || !os.SameFile(info, now) {
			return errors.New("restart preparation scratch changed")
		}
		if e = root.RemoveAll(filepath.Base(scratch)); e != nil {
			return errors.New("restart preparation cleanup failed")
		}
		if e = syncDirectory(root); e != nil {
			return e
		}
		r.PreparationVerified = true
		return c.Err()
	}
	old, e := manageLocalWithPolicy(ctx, dir, receipt, binary, localRestartStop, nil, nil, nil, guard)
	if expectedStoppedSet != "" {
		r.SupervisorBudgetLimit = supervisorBudgetLimit
		r.SupervisorBudgetUsed = guard.budgetUsed
		if guard.policy != nil {
			r.SupervisorBudgetLimit = guard.policy.MaxAttempts
			r.SupervisorCooldownSeconds = guard.policy.CooldownSeconds
		}
	}
	r.OldCleanupVerified = old.CleanupVerified
	if e != nil || !old.CleanupVerified || old.RecoveryReviewRequired {
		return r, errors.Join(e, errors.New("original generation cleanup not verified; review required"))
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	// The old lease is released only after verified cleanup. A competing
	// start may win the slot; normal admission refuses rather than stopping it.
	if supervisorCheck != nil {
		if e = supervisorCheck(); e != nil {
			return r, e
		}
	}
	r.NewGeneration, e = StartLocal(ctx, s, admission, pin, store, filepath.Dir(dir), binary, mapping)
	if e != nil {
		return r, e
	}
	n := r.NewGeneration
	if !n.AllRunningObserved || !n.AllDelegatedEvidenceObserved || n.RecoveryReviewRequired || n.PlanSHA256 != guard.plan || n.AdmissionSHA256 != pin || n.SessionDirectory == dir || n.ReceiptSHA256 == receipt {
		return r, errors.New("fresh generation requires review")
	}
	if supervisorCheck != nil {
		if e = supervisorCheck(); e != nil {
			return r, e
		}
	}
	r.Restarted = true
	r.RecoveryReviewRequired = false
	return r, nil
}
