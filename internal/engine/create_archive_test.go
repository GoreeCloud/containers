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

func TestCreateArchivePublicationRetry(t *testing.T) {
	for _, mode := range []string{"interrupted-stage", "late-conflict", "partial-stage"} {
		t.Run(mode, func(t *testing.T) {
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
			rec := journalRecord{Version: 5, ID: "worker", Operation: "create", Create: &v, DispatchNonce: strings.Repeat("b", 32)}
			raw, e := json.Marshal(rec)
			if e != nil {
				t.Fatal(e)
			}
			pin := volumeDigest(raw)
			name := "undispatched-worker-" + strings.TrimPrefix(pin, "sha256:") + ".json"
			root, e := os.OpenRoot(state)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			if e = volumeEvidence(root, "journal/worker.pending", rec); e != nil {
				t.Fatal(e)
			}
			locks, e := root.OpenRoot("locks")
			if e != nil {
				t.Fatal(e)
			}
			defer locks.Close()
			if mode == "partial-stage" {
				if e = locks.WriteFile("archive-stage-fixture.tmp", []byte("{partial"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				e = publishCreateArchive(locks, name, pin, rec, func() error {
					if mode == "late-conflict" {
						return locks.WriteFile(name, []byte("conflict"), 0600)
					}
					return errors.New("synthetic interruption after durable stage")
				})
				if e == nil {
					t.Fatal("publication should fail")
				}
			}
			if mode == "late-conflict" {
				b, e := locks.ReadFile(name)
				if e != nil || string(b) != "conflict" {
					t.Fatal("existing archive overwritten", e)
				}
			} else {
				if _, e = locks.Lstat(name); !os.IsNotExist(e) {
					t.Fatal("partial final archive visible", e)
				}
			}
			report, e := (&Engine{StateRoot: state}).CancelUndispatchedCreate(ctx, "worker", pin)
			if mode == "late-conflict" {
				if e == nil || report.JournalCleared {
					t.Fatal("conflicting archive admitted", report, e)
				}
				b, e := root.ReadFile("journal/worker.pending")
				if e != nil || volumeDigest(b) != pin {
					t.Fatal("journal lost", e)
				}
				return
			}
			if e != nil || !report.JournalCleared || !report.Archived || report.RuntimeInvoked {
				t.Fatal(report, e)
			}
			b, e := locks.ReadFile(name)
			if e != nil || volumeDigest(b) != pin {
				t.Fatal("archive mismatch", e)
			}
			entries, e := os.ReadDir(filepath.Join(state, "locks"))
			if e != nil {
				t.Fatal(e)
			}
			stages := 0
			for _, f := range entries {
				if strings.HasPrefix(f.Name(), "archive-stage-") {
					stages++
				}
			}
			if stages != 1 {
				t.Fatal("original stage evidence not preserved", stages)
			}
		})
	}
}
