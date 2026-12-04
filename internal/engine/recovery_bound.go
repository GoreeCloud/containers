package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// BoundStopReview exposes only local evidence classifications; it is not
// permission to delete a container or clear a journal.
type BoundStopReview struct {
	ReadOnly                 bool `json:"readOnly"`
	OriginalBindingRecorded  bool `json:"originalBindingRecorded"`
	StoppedMetadataVerified  bool `json:"stoppedMetadataVerified"`
	OriginalProcessAbsent    bool `json:"originalProcessAbsent"`
	OriginalCgroupRecorded   bool `json:"originalCgroupRecorded"`
	OriginalCgroupEmpty      bool `json:"originalCgroupEmpty"`
	OriginalCgroupPathAbsent bool `json:"originalCgroupPathAbsent"`
	RecoveryRequired         bool `json:"recoveryRequired"`
	RecoveryAuthorized       bool `json:"recoveryAuthorized"`
	JournalCleared           bool `json:"journalCleared"`
}

func (e *Engine) ReviewBoundStop(ctx context.Context, id, pin string) (BoundStopReview, error) {
	return e.reviewBoundStop(ctx, id, pin, nil, nil)
}

// The optional observer runs under the same cooperative lock, only after all
// original evidence is verified. It cannot authorize journal clearance.
func (e *Engine) reviewBoundStop(ctx context.Context, id, pin string, observer func(*os.Root, os.FileInfo, os.FileInfo, os.FileInfo, BoundStopReview) error, commit func(*os.Root, os.FileInfo, os.FileInfo, os.FileInfo, BoundStopReview) error) (r BoundStopReview, err error) {
	r = BoundStopReview{ReadOnly: true, RecoveryRequired: true}
	if ctx == nil || !helperDigestPattern.MatchString(pin) {
		return r, errors.New("independent journal digest required")
	}
	err = WithContainerLock(ctx, e.StateRoot, id, func() error {
		root, err := journalRoot(e.StateRoot)
		if err != nil {
			return err
		}
		defer root.Close()
		before, err := root.Lstat(".")
		if err != nil {
			return err
		}
		j, err := root.Lstat("journal")
		if err != nil {
			return err
		}
		name := "journal/" + id + ".pending"
		marker, err := root.Lstat(name)
		if err != nil {
			return err
		}
		var record journalRecord
		if err = pinnedVolumeEvidence(root, name, pin, &record); err != nil {
			return err
		}
		if !validJournalRecord(record, id) || (record.Version != 2 && record.Version != 4) {
			return errors.New("original bound-stop journal required; legacy journal remains unresolved")
		}
		r.OriginalBindingRecorded = true
		b := *record.Binding
		var group *os.Root
		if record.Cgroup != nil {
			group, err = kernelCgroupRoot()
			if err != nil {
				return err
			}
			defer group.Close()
			r.OriginalCgroupRecorded = true
		}
		var observation groupObservation

		check := func() error {
			if err := verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
				return err
			}
			if err := verifyRecoveryMarker(root, name, marker); err != nil {
				return err
			}
			var again journalRecord
			if err := pinnedVolumeEvidence(root, name, pin, &again); err != nil {
				return err
			}
			if !validJournalRecord(again, id) || again.Version != record.Version || *again.Binding != b || !sameStopGroup(again.Cgroup, record.Cgroup) {
				return errors.New("bound journal changed")
			}
			state, got, err := e.boundState(ctx, id, b.Bundle)
			if err != nil || state.Status != "stopped" || state.PID != 0 || !sameBinding(b, got, "stopped") {
				return errors.New("original stopped metadata not verified")
			}
			boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(boot)) != b.BootSHA256 {
				return errors.New("original boot required")
			}
			proc, err := os.OpenRoot("/proc/" + strconv.FormatInt(b.ProcessPID, 10))
			if os.IsNotExist(err) {
				return ctx.Err()
			}
			if err != nil {
				return errors.New("original process observation unavailable")
			}
			defer proc.Close()
			raw, err := boundedKernelRead(proc, "stat")
			if err != nil {
				return err
			}
			gen, err := procGeneration(raw, b.ProcessPID)
			if err != nil {
				return err
			}
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("goreecloud-process-v1\x00"+strings.TrimSpace(string(boot))+"\x00"+strconv.FormatInt(b.ProcessPID, 10)+"\x00"+gen)))
			if digest == b.ProcessSHA256 {
				return errors.New("original process generation still present")
			}
			return ctx.Err()
		}
		for n := 0; n < 2; n++ {
			if err = check(); err != nil {
				return err
			}
			if group != nil {
				value, err := reviewStopGroup(group, id, *record.Cgroup)
				if err != nil {
					return err
				}
				if n == 0 {
					observation = value
				} else if value != observation {
					return errors.New("cgroup observation changed")
				}
			}
		}
		if err = check(); err != nil {
			return err
		}
		// The final runtime-state check can take time. Re-observe the
		// original cgroup after it rather than returning an older sample.
		if group != nil {
			value, e := reviewStopGroup(group, id, *record.Cgroup)
			if e != nil || value != observation {
				return errors.New("final cgroup observation changed or unavailable")
			}
		}
		if err = verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
			return err
		}
		if err = verifyRecoveryMarker(root, name, marker); err != nil {
			return err
		}
		r.StoppedMetadataVerified = true
		r.OriginalProcessAbsent = true
		r.OriginalCgroupEmpty = observation == groupEmpty
		r.OriginalCgroupPathAbsent = observation == groupPathAbsent
		if observer != nil {
			if err = ctx.Err(); err != nil {
				return err
			}
			if err = observer(root, before, j, marker, r); err != nil {
				return err
			}
			if err = check(); err != nil {
				return err
			}
			if group != nil {
				value, e := reviewStopGroup(group, id, *record.Cgroup)
				if e != nil || value != observation {
					return errors.New("post-receipt cgroup observation changed")
				}
			}
			if err = verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
				return err
			}
			if err = verifyRecoveryMarker(root, name, marker); err != nil {
				return err
			}
		}
		if commit != nil {
			if err = ctx.Err(); err != nil {
				return err
			}
			return commit(root, before, j, marker, r)
		}
		return ctx.Err()
	})
	return r, err
}

func sameStopGroup(a, b *stopCgroupIntent) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
