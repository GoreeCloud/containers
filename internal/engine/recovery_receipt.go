package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/GoreeCloud/containers/internal/atomicpublish"
)

// A receipt is a private historical observation, not a capability, permission
// to repair, proof of current absence, or permission to clear the journal.
type BoundStopReceipt struct {
	Version                 int             `json:"version"`
	ID                      string          `json:"id"`
	JournalSHA256           string          `json:"journalSHA256"`
	StateDevice             uint64          `json:"stateDevice"`
	StateInode              uint64          `json:"stateInode"`
	MarkerDevice            uint64          `json:"markerDevice"`
	MarkerInode             uint64          `json:"markerInode"`
	MarkerChangeSeconds     int64           `json:"markerChangeSeconds"`
	MarkerChangeNanoseconds int64           `json:"markerChangeNanoseconds"`
	Review                  BoundStopReview `json:"review"`
}

type BoundStopReceiptResult struct {
	ReceiptSHA256      string `json:"receiptSHA256"`
	ReceiptPersisted   bool   `json:"receiptPersisted"`
	RecoveryRequired   bool   `json:"recoveryRequired"`
	RecoveryAuthorized bool   `json:"recoveryAuthorized"`
	JournalCleared     bool   `json:"journalCleared"`
}

func completeStopReview(r BoundStopReview) bool {
	return r.ReadOnly && r.OriginalBindingRecorded && r.StoppedMetadataVerified && r.OriginalProcessAbsent && r.OriginalCgroupRecorded && (r.OriginalCgroupEmpty != r.OriginalCgroupPathAbsent) && r.RecoveryRequired && !r.RecoveryAuthorized && !r.JournalCleared
}

func stopReceiptName(r BoundStopReceipt) (string, string, error) {
	if r.Version != 1 || ValidateID(r.ID) != nil || !helperDigestPattern.MatchString(r.JournalSHA256) || r.StateInode == 0 || r.MarkerInode == 0 || r.MarkerChangeSeconds <= 0 || r.MarkerChangeNanoseconds < 0 || r.MarkerChangeNanoseconds >= 1000000000 || !completeStopReview(r.Review) {
		return "", "", errors.New("complete original stop evidence required")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", "", err
	}
	pin := volumeDigest(raw)
	return "stop-review-" + strings.TrimPrefix(pin, "sha256:") + ".json", pin, nil
}

// RecordBoundStopReview requires a v4 cgroup-bound stop and a separately
// retained journal pin. Publication is no-replace and original evidence
// remains pending. A failure after publication leaves historical evidence;
// re-run the read-only review rather than replaying a runtime action.
func (e *Engine) RecordBoundStopReview(ctx context.Context, id, pin string) (BoundStopReceiptResult, error) {
	result := BoundStopReceiptResult{RecoveryRequired: true}
	var receiptPin string
	_, err := e.reviewBoundStop(ctx, id, pin, func(root *os.Root, before, journal, marker os.FileInfo, review BoundStopReview) error {
		a, ok := before.Sys().(*syscall.Stat_t)
		b, bok := marker.Sys().(*syscall.Stat_t)
		if !ok || !bok {
			return errors.New("original inode evidence required")
		}
		rec := BoundStopReceipt{Version: 1, ID: id, JournalSHA256: pin, StateDevice: uint64(a.Dev), StateInode: a.Ino, MarkerDevice: uint64(b.Dev), MarkerInode: b.Ino, MarkerChangeSeconds: b.Ctim.Sec, MarkerChangeNanoseconds: b.Ctim.Nsec, Review: review}
		name, digest, err := stopReceiptName(rec)
		if err != nil {
			return err
		}
		locks, err := root.Lstat("locks")
		if err != nil || privateStateInfo(locks) != nil {
			return errors.New("private receipt parent required")
		}
		dir, err := root.OpenRoot("locks")
		if err != nil {
			return err
		}
		defer dir.Close()
		i, err := dir.Stat(".")
		if err != nil || !os.SameFile(i, locks) {
			return errors.New("receipt parent changed")
		}
		check := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := verifyRuntimeDirectories(root, e.StateRoot, before, "journal", journal); err != nil {
				return err
			}
			if err := verifyRuntimeDirectories(root, e.StateRoot, before, "locks", locks); err != nil {
				return err
			}
			return verifyRecoveryMarker(root, "journal/"+id+".pending", marker)
		}
		if err = check(); err != nil {
			return err
		}
		if err = publishStopReceipt(dir, name, digest, rec, check); err != nil {
			return err
		}
		if err = check(); err != nil {
			return err
		}
		receiptPin = digest
		return nil
	}, nil)
	if err != nil {
		return result, err
	}
	result.ReceiptSHA256 = receiptPin
	result.ReceiptPersisted = true
	return result, nil
}

func publishStopReceipt(root *os.Root, name, pin string, rec BoundStopReceipt, beforePublish func() error) error {
	expected, digest, err := stopReceiptName(rec)
	if err != nil || expected != name || digest != pin {
		return errors.New("exact receipt identity required")
	}
	if _, err = root.Lstat(name); !os.IsNotExist(err) {
		return errors.New("receipt already exists or destination uncertain; do not overwrite")
	}
	stage := "stop-review-stage-" + rand.Text() + ".tmp"
	if err = volumeEvidence(root, stage, rec); err != nil {
		return err
	}
	initial, err := root.Lstat(stage)
	if err != nil {
		return err
	}
	var got BoundStopReceipt
	if err = pinnedVolumeEvidence(root, stage, pin, &got); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if beforePublish != nil {
		if err = beforePublish(); err != nil {
			return err
		}
	}
	if err = verifyPendingIdentity(root, stage, initial); err != nil {
		return err
	}
	if err = pinnedVolumeEvidence(root, stage, pin, &got); err != nil {
		return err
	}
	if err = atomicpublish.RenameNoReplace(dir, stage, name); err != nil {
		return err
	}
	if err = dir.Sync(); err != nil {
		return err
	}
	final, err := root.Lstat(name)
	if err != nil || !os.SameFile(initial, final) {
		return errors.New("receipt publication uncertain")
	}
	return pinnedVolumeEvidence(root, name, pin, &got)
}
