package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUndispatchedCreateCancellation(t *testing.T) {
	for _, mode := range []string{"success", "retry-archive", "wrong-pin", "legacy-dispatched", "metadata-present", "changed-config", "conflicting-archive", "invalid-nonce"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			state := journalFixture(t)
			bundle := t.TempDir()
			cfg := filepath.Join(bundle, "config.json")
			if e := os.WriteFile(cfg, []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
			v, e := captureCreateIntent(ctx, state, "worker", bundle, true)
			if e != nil {
				t.Fatal(e)
			}
			rec := journalRecord{Version: 5, ID: "worker", Operation: "create", Create: &v, DispatchNonce: strings.Repeat("a", 32)}
			if mode == "legacy-dispatched" {
				rec.Version = 3
				rec.DispatchNonce = ""
			}
			if mode == "invalid-nonce" {
				rec.DispatchNonce = "bad"
			}
			root, e := os.OpenRoot(state)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			if e = volumeEvidence(root, "journal/worker.pending", rec); e != nil {
				t.Fatal(e)
			}
			raw, e := json.Marshal(rec)
			if e != nil {
				t.Fatal(e)
			}
			pin := volumeDigest(raw)
			actual := pin
			archive := "locks/undispatched-worker-" + strings.TrimPrefix(pin, "sha256:") + ".json"
			switch mode {
			case "wrong-pin":
				pin = "sha256:" + strings.Repeat("0", 64)
			case "metadata-present":
				if e = os.Mkdir(filepath.Join(state, "worker"), 0700); e != nil {
					t.Fatal(e)
				}
			case "changed-config":
				if e = os.WriteFile(cfg, []byte("{ }"), 0600); e != nil {
					t.Fatal(e)
				}
			case "retry-archive":
				if e = volumeEvidence(root, archive, rec); e != nil {
					t.Fatal(e)
				}
			case "conflicting-archive":
				if e = root.WriteFile(archive, []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			engine := &Engine{StateRoot: state}
			r, e := engine.CancelUndispatchedCreate(ctx, "worker", pin)
			ok := mode == "success" || mode == "retry-archive"
			if (e == nil) != ok || r.RuntimeInvoked || r.DeploymentAuthorized {
				t.Fatal(r, e)
			}
			if ok {
				if !r.OriginalIntentVerified || !r.DispatchNotRecorded || !r.Archived || !r.JournalCleared {
					t.Fatal(r)
				}
				if _, e = root.Lstat("journal/worker.pending"); !os.IsNotExist(e) {
					t.Fatal("marker remains", e)
				}
				b, e := root.ReadFile(archive)
				if e != nil || volumeDigest(b) != actual {
					t.Fatal("archive mismatch", e)
				}
				if _, e = engine.CancelUndispatchedCreate(ctx, "worker", pin); e == nil {
					t.Fatal("replay accepted")
				}
			} else {
				b, e := root.ReadFile("journal/worker.pending")
				if e != nil || volumeDigest(b) != actual {
					t.Fatal("original marker changed", e)
				}
				if r.JournalCleared {
					t.Fatal("unsafe clearance")
				}
			}
		})
	}
}

func TestCreateDispatchPrecedesAction(t *testing.T) {
	state := journalFixture(t)
	bundle := t.TempDir()
	if e := os.WriteFile(filepath.Join(bundle, "config.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	v, e := captureCreateIntent(ctx, state, "worker", bundle, true)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	_, e = runJournaledMutationWithCreate(ctx, state, "worker", "create", nil, &v, func() ([]byte, error) {
		called = true
		b, e := os.ReadFile(filepath.Join(state, "journal/worker.pending"))
		if e != nil {
			t.Fatal(e)
		}
		var rec journalRecord
		if json.Unmarshal(b, &rec) != nil || rec.Version != 3 || rec.DispatchNonce != "" || !validJournalRecord(rec, "worker") {
			t.Fatal("action before dispatch marker")
		}
		return nil, errors.New("synthetic uncertain runtime")
	})
	if !called || !errors.Is(e, ErrUnresolvedMutation) {
		t.Fatal(called, e)
	}
	b, e := os.ReadFile(filepath.Join(state, "journal/worker.pending"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = (&Engine{StateRoot: state}).CancelUndispatchedCreate(ctx, "worker", volumeDigest(b)); e == nil {
		t.Fatal("dispatched mutation canceled")
	}
}

func TestCreateDispatchFailureNeverCallsAction(t *testing.T) {
	state := journalFixture(t)
	bundle := t.TempDir()
	if e := os.WriteFile(filepath.Join(bundle, "config.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	v, e := captureCreateIntent(ctx, state, "worker", bundle, true)
	if e != nil {
		t.Fatal(e)
	}
	// Synthetic missing staging directory exercises the actual journal writer.
	if e = os.Remove(filepath.Join(state, "locks")); e != nil {
		t.Fatal(e)
	}
	_, e = runJournaledMutationWithCreate(ctx, state, "worker", "create", nil, &v, func() ([]byte, error) { t.Fatal("action after dispatch failure"); return nil, nil })
	if !errors.Is(e, ErrUnresolvedMutation) {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(state, "journal/worker.pending"))
	if e != nil {
		t.Fatal(e)
	}
	var rec journalRecord
	if json.Unmarshal(raw, &rec) != nil || rec.Version != 5 || !validJournalRecord(rec, "worker") {
		t.Fatal("pre-dispatch record not preserved")
	}
	if e = os.Mkdir(filepath.Join(state, "locks"), 0700); e != nil {
		t.Fatal(e)
	}
	report, e := (&Engine{StateRoot: state}).CancelUndispatchedCreate(ctx, "worker", volumeDigest(raw))
	if e != nil || !report.JournalCleared || !report.Archived || report.RuntimeInvoked {
		t.Fatal(report, e)
	}
}
