package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/GoreeCloud/containers/internal/atomicpublish"
)

// A v5 record is a durable intent only. A cooperating writer must publish
// and sync v3 before it can invoke the runtime. A failed transition never
// invokes action. Filesystem durability and the per-ID lock are required.
func commitCreateDispatch(root *os.Root, state, name string, before, journal, old os.FileInfo, rec journalRecord) (os.FileInfo, error) {
	if rec.Version != 5 || !validJournalRecord(rec, rec.ID) {
		return nil, errors.New("invalid pre-dispatch marker")
	}
	locks, err := root.Lstat("locks")
	if err != nil || privateStateInfo(locks) != nil {
		return nil, errors.New("private locks directory required")
	}
	stageRoot, err := root.OpenRoot("locks")
	if err != nil {
		return nil, err
	}
	defer stageRoot.Close()
	observed, err := stageRoot.Stat(".")
	if err != nil || !os.SameFile(observed, locks) {
		return nil, errors.New("locks descriptor changed")
	}
	stage := "dispatch-" + rand.Text() + ".tmp"
	rec.Version = 3
	rec.DispatchNonce = ""
	if err = volumeEvidence(stageRoot, stage, rec); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err = verifyPendingIdentity(root, name, old); err != nil {
		return nil, err
	}
	if err = verifyRuntimeDirectories(root, state, before, "journal", journal); err != nil {
		return nil, err
	}
	if err = verifyRuntimeDirectories(root, state, before, "locks", locks); err != nil {
		return nil, err
	}
	if err = root.Rename("locks/"+stage, name); err != nil {
		return nil, err
	}
	if err = syncJournalDirectory(root); err != nil {
		return nil, err
	}
	dir, err := stageRoot.Open(".")
	if err != nil {
		return nil, err
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return nil, err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	var got journalRecord
	if err = pinnedVolumeEvidence(root, name, volumeDigest(raw), &got); err != nil {
		return nil, err
	}
	if !validJournalRecord(got, rec.ID) || got.Version != 3 {
		return nil, errors.New("dispatch marker not verified")
	}
	if err = verifyPendingIdentity(root, name, info); err != nil {
		return nil, err
	}
	if err = verifyRuntimeDirectories(root, state, before, "journal", journal); err != nil {
		return nil, err
	}
	if err = verifyRuntimeDirectories(root, state, before, "locks", locks); err != nil {
		return nil, err
	}
	return info, nil
}

type PreDispatchCancellation struct {
	OriginalIntentVerified bool `json:"originalIntentVerified"`
	DispatchNotRecorded    bool `json:"dispatchNotRecorded"`
	Archived               bool `json:"archived"`
	JournalCleared         bool `json:"journalCleared"`
	RuntimeInvoked         bool `json:"runtimeInvoked"`
	DeploymentAuthorized   bool `json:"deploymentAuthorized"`
}

// CancelUndispatchedCreate is an explicit local reconciliation of the NEW
// v5 protocol only. It cannot repair legacy v1-v4, prove global process
// absence or authorize any workload. Preserve the original record before
// clearing the exact pending name; an interrupted archive may be retried.
func (e *Engine) CancelUndispatchedCreate(ctx context.Context, id, pin string) (r PreDispatchCancellation, err error) {
	if ctx == nil || !helperDigestPattern.MatchString(pin) {
		return r, errors.New("independent pre-dispatch marker digest required")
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
		l, err := root.Lstat("locks")
		if err != nil || privateStateInfo(l) != nil {
			return errors.New("private locks directory required")
		}
		name := "journal/" + id + ".pending"
		marker, err := root.Lstat(name)
		if err != nil {
			return err
		}
		var rec journalRecord
		if err = pinnedVolumeEvidence(root, name, pin, &rec); err != nil {
			return err
		}
		if rec.Version != 5 || !validJournalRecord(rec, id) {
			return errors.New("undispatched v5 create required; legacy/dispatch evidence preserved")
		}
		check := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			v, err := captureCreateIntent(ctx, e.StateRoot, id, rec.Create.Bundle, true)
			if err != nil || v != *rec.Create {
				return errors.New("original undispatched create intent or absent metadata not verified")
			}
			if err = verifyPendingIdentity(root, name, marker); err != nil {
				return err
			}
			var again journalRecord
			if err = pinnedVolumeEvidence(root, name, pin, &again); err != nil || again.Version != 5 || !validJournalRecord(again, id) {
				return errors.New("pre-dispatch marker changed")
			}
			if err = verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
				return err
			}
			return verifyRuntimeDirectories(root, e.StateRoot, before, "locks", l)
		}
		if err = check(); err != nil {
			return err
		}
		archiveRoot, err := root.OpenRoot("locks")
		if err != nil {
			return err
		}
		defer archiveRoot.Close()
		observed, err := archiveRoot.Stat(".")
		if err != nil || !os.SameFile(observed, l) {
			return errors.New("archive parent descriptor changed")
		}
		archive := "undispatched-" + id + "-" + strings.TrimPrefix(pin, "sha256:") + ".json"
		if _, err = archiveRoot.Lstat(archive); os.IsNotExist(err) {
			if err = publishCreateArchive(archiveRoot, archive, pin, rec, nil); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		var archived journalRecord
		if err = pinnedVolumeEvidence(archiveRoot, archive, pin, &archived); err != nil || archived.Version != 5 || !validJournalRecord(archived, id) {
			return errors.New("exact archive not verified")
		}
		f, err := archiveRoot.Open(archive)
		if err != nil {
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
		dir, err := archiveRoot.Open(".")
		if err != nil {
			return err
		}
		if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
			return err
		}
		if err = check(); err != nil {
			return err
		}
		if err = pinnedVolumeEvidence(archiveRoot, archive, pin, &archived); err != nil {
			return err
		}
		r.OriginalIntentVerified = true
		r.DispatchNotRecorded = true
		r.Archived = true
		if err = root.Remove(name); err != nil {
			return err
		}
		if err = syncJournalDirectory(root); err != nil {
			return err
		}
		if _, err = root.Lstat(name); !os.IsNotExist(err) {
			return errors.New("pending marker remains or cannot be observed")
		}
		if err = verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
			return err
		}
		if err = verifyRuntimeDirectories(root, e.StateRoot, before, "locks", l); err != nil {
			return err
		}
		if err = pinnedVolumeEvidence(archiveRoot, archive, pin, &archived); err != nil {
			return err
		}
		r.JournalCleared = true
		return nil
	})
	return r, err
}

// Publish a fully synced, exact archive from a separate random stage. A
// process interruption while writing the stage cannot leave a partial final
// archive. Existing destinations are never replaced, even if malformed.
// The optional boundary callback is private to synthetic regression tests.
func publishCreateArchive(root *os.Root, name, pin string, rec journalRecord, afterStage func() error) error {
	if rec.Version != 5 || !validJournalRecord(rec, rec.ID) {
		return errors.New("invalid archive record")
	}
	expected := "undispatched-" + rec.ID + "-" + strings.TrimPrefix(pin, "sha256:") + ".json"
	if !helperDigestPattern.MatchString(pin) || name != expected {
		return errors.New("exact archive name required")
	}
	stage := "archive-stage-" + rand.Text() + ".tmp"
	if err := volumeEvidence(root, stage, rec); err != nil {
		return err
	}
	var got journalRecord
	if err := pinnedVolumeEvidence(root, stage, pin, &got); err != nil {
		return err
	}
	initial, err := root.Lstat(stage)
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if afterStage != nil {
		if err = afterStage(); err != nil {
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
		return errors.Join(errors.New("archive publication refused; retain stage and original journal"), err)
	}
	if err = dir.Sync(); err != nil {
		return err
	}
	final, err := root.Lstat(name)
	if err != nil || !os.SameFile(initial, final) {
		return errors.New("published archive identity uncertain")
	}
	return pinnedVolumeEvidence(root, name, pin, &got)
}
