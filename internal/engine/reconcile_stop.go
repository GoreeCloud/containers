package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/GoreeCloud/containers/internal/atomicpublish"
)

// Only the fixed isolated recovery-canary protocol is admitted. The operation
// never signals, deletes, starts, or adopts a guest; it archives a completed
// stop intent after fresh review. General managed stack recovery is separate.
var recoveryWorkspace = regexp.MustCompile(`^/tmp/gc-vps-canary[.][A-Za-z0-9]{8}$`)

type StopReconciliation struct {
	OriginalArchived     bool   `json:"originalArchived"`
	JournalCleared       bool   `json:"journalCleared"`
	ReceiptSHA256        string `json:"receiptSHA256,omitempty"`
	RuntimeMutated       bool   `json:"runtimeMutated"`
	DeploymentAuthorized bool   `json:"deploymentAuthorized"`
}

func recoveryCanaryIdentity(state, id string) bool {
	w := filepath.Dir(filepath.Dir(state))
	return recoveryWorkspace.MatchString(w) && state == filepath.Join(w, "runtime", "goreecloud-containers") && id == "gc-recovery-"+strings.ToLower(strings.TrimPrefix(filepath.Base(w), "gc-vps-canary."))+"-stop"
}
func verifyRecoveryCanary(ctx context.Context, state, id string, rec journalRecord) error {
	if !recoveryCanaryIdentity(state, id) || rec.Version != 4 || !validJournalRecord(rec, id) || rec.Binding.Bundle != filepath.Join(filepath.Dir(filepath.Dir(state)), "bundle") {
		return errors.New("isolated bound-stop canary required")
	}
	if err := VerifyManagedStaging(ctx); err != nil {
		return err
	}
	self, err := os.OpenRoot("/proc/self")
	if err != nil {
		return err
	}
	defer self.Close()
	raw, err := boundedKernelRead(self, "cgroup")
	if err != nil {
		return err
	}
	scope, err := stagingParent(raw)
	if err != nil {
		return err
	}
	_, err = stagingGuestPath("0::/"+rec.Cgroup.Path, id, scope)
	return err
}
func matchStopReceipt(root *os.Root, id, pin, receiptPin string, before, marker os.FileInfo, review BoundStopReview) error {
	if !helperDigestPattern.MatchString(receiptPin) || !completeStopReview(review) {
		return errors.New("complete independent receipt required")
	}
	var got BoundStopReceipt
	if err := pinnedVolumeEvidence(root, "locks/stop-review-"+strings.TrimPrefix(receiptPin, "sha256:")+".json", receiptPin, &got); err != nil {
		return err
	}
	a, ok := before.Sys().(*syscall.Stat_t)
	b, bok := marker.Sys().(*syscall.Stat_t)
	if !ok || !bok {
		return errors.New("inode evidence required")
	}
	expected := BoundStopReceipt{Version: 1, ID: id, JournalSHA256: pin, StateDevice: uint64(a.Dev), StateInode: a.Ino, MarkerDevice: uint64(b.Dev), MarkerInode: b.Ino, MarkerChangeSeconds: b.Ctim.Sec, MarkerChangeNanoseconds: b.Ctim.Nsec, Review: review}
	_, digest, err := stopReceiptName(expected)
	if err != nil || digest != receiptPin || got != expected {
		return errors.New("receipt does not match current original marker and review")
	}
	return nil
}

// A fully synced independent copy is published without replacement. An exact
// already-published archive can be verified on retry; malformed collisions
// fail closed. The caller retains the pending marker until a fresh review.
func archiveStopIntent(root *os.Root, name, pin string, rec journalRecord, check func() error) error {
	if rec.Version != 4 || !validJournalRecord(rec, rec.ID) || !helperDigestPattern.MatchString(pin) {
		return errors.New("bound stop intent required")
	}
	raw, err := json.Marshal(rec)
	if err != nil || volumeDigest(raw) != pin {
		return errors.New("original archive pin mismatch")
	}
	if _, err = root.Lstat(name); os.IsNotExist(err) {
		stage := "stop-archive-stage-" + rand.Text() + ".tmp"
		if err = volumeEvidence(root, stage, rec); err != nil {
			return err
		}
		initial, err := root.Lstat(stage)
		if err != nil {
			return err
		}
		if err = check(); err != nil {
			return err
		}
		var got journalRecord
		if err = verifyPendingIdentity(root, stage, initial); err != nil {
			return err
		}
		if err = pinnedVolumeEvidence(root, stage, pin, &got); err != nil {
			return err
		}
		dir, err := root.Open(".")
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = atomicpublish.RenameNoReplace(dir, stage, name); err != nil {
			return err
		}
		if err = dir.Sync(); err != nil {
			return err
		}
		final, err := root.Lstat(name)
		if err != nil || !os.SameFile(initial, final) {
			return errors.New("archive identity uncertain")
		}
	} else if err != nil {
		return err
	}
	var got journalRecord
	if err = pinnedVolumeEvidence(root, name, pin, &got); err != nil {
		return err
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (e *Engine) ReconcileCanaryStop(ctx context.Context, id, pin, receiptPin string) (StopReconciliation, error) {
	result := StopReconciliation{}
	if ctx == nil || !recoveryCanaryIdentity(e.StateRoot, id) || !helperDigestPattern.MatchString(pin) || !helperDigestPattern.MatchString(receiptPin) {
		return result, errors.New("exact isolated canary and independent pins required")
	}
	if err := VerifyManagedStaging(ctx); err != nil {
		return result, err
	}
	name := "journal/" + id + ".pending"
	archive := "reconciled-stop-" + strings.TrimPrefix(receiptPin, "sha256:") + ".json"
	var lockInfo os.FileInfo
	check := func(root *os.Root, before, j, marker os.FileInfo, r BoundStopReview) (journalRecord, error) {
		var rec journalRecord
		if err := ctx.Err(); err != nil {
			return rec, err
		}
		if err := verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
			return rec, err
		}
		if err := verifyRuntimeDirectories(root, e.StateRoot, before, "locks", lockInfo); err != nil {
			return rec, err
		}
		if err := verifyRecoveryMarker(root, name, marker); err != nil {
			return rec, err
		}
		if err := pinnedVolumeEvidence(root, name, pin, &rec); err != nil {
			return rec, err
		}
		if err := verifyRecoveryCanary(ctx, e.StateRoot, id, rec); err != nil {
			return rec, err
		}
		return rec, matchStopReceipt(root, id, pin, receiptPin, before, marker, r)
	}
	_, err := e.reviewBoundStop(ctx, id, pin, func(root *os.Root, before, j, marker os.FileInfo, r BoundStopReview) error {
		var err error
		lockInfo, err = root.Lstat("locks")
		if err != nil || privateStateInfo(lockInfo) != nil {
			return errors.New("private archive parent required")
		}
		rec, err := check(root, before, j, marker, r)
		if err != nil {
			return err
		}
		locks, err := root.OpenRoot("locks")
		if err != nil {
			return err
		}
		defer locks.Close()
		observed, err := locks.Stat(".")
		if err != nil || !os.SameFile(observed, lockInfo) {
			return errors.New("archive parent changed")
		}
		if err = archiveStopIntent(locks, archive, pin, rec, func() error { _, err := check(root, before, j, marker, r); return err }); err != nil {
			return err
		}
		result.OriginalArchived = true
		return nil
	}, func(root *os.Root, before, j, marker os.FileInfo, r BoundStopReview) error {
		if _, err := check(root, before, j, marker, r); err != nil {
			return err
		}
		var original journalRecord
		if err := pinnedVolumeEvidence(root, "locks/"+archive, pin, &original); err != nil {
			return err
		}
		if err := verifyRecoveryMarker(root, name, marker); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := root.Remove(name); err != nil {
			return err
		}
		if err := syncJournalDirectory(root); err != nil {
			return err
		}
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			return errors.New("journal absence uncertain")
		}
		if err := verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
			return err
		}
		if err := verifyRuntimeDirectories(root, e.StateRoot, before, "locks", lockInfo); err != nil {
			return err
		}
		return pinnedVolumeEvidence(root, "locks/"+archive, pin, &original)
	})
	if err != nil {
		return result, err
	}
	result.JournalCleared = true
	result.ReceiptSHA256 = receiptPin
	return result, nil
}
