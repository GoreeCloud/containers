package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateIntentReview(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"absent", "present", "changed-config", "replaced-config", "wrong-pin", "legacy", "existing-before-create"} {
		t.Run(mode, func(t *testing.T) {
			root := journalFixture(t)
			dir := t.TempDir()
			cfg := filepath.Join(dir, "config.json")
			if e := os.WriteFile(cfg, []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
			if mode == "existing-before-create" {
				if e := os.Mkdir(filepath.Join(root, "worker"), 0700); e != nil {
					t.Fatal(e)
				}
				if _, e := captureCreateIntent(ctx, root, "worker", dir, true); e == nil {
					t.Fatal("preexisting metadata accepted")
				}
				return
			}
			v, e := captureCreateIntent(ctx, root, "worker", dir, true)
			if e != nil {
				t.Fatal(e)
			}
			intent := &v
			if mode == "legacy" {
				intent = nil
			}
			_, e = runJournaledMutationWithCreate(ctx, root, "worker", "create", nil, intent, func() ([]byte, error) { return nil, errors.New("interrupted create") })
			if !errors.Is(e, ErrUnresolvedMutation) {
				t.Fatal(e)
			}
			marker := filepath.Join(root, "journal/worker.pending")
			raw, e := os.ReadFile(marker)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "present" {
				if e = os.Mkdir(filepath.Join(root, "worker"), 0700); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "changed-config" {
				if e = os.WriteFile(cfg, []byte("{ }"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "replaced-config" {
				if e = os.WriteFile(cfg+".new", []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(cfg+".new", cfg); e != nil {
					t.Fatal(e)
				}
			}
			pin := volumeDigest(raw)
			if mode == "wrong-pin" {
				pin = "sha256:" + strings.Repeat("0", 64)
			}
			rt := &Engine{StateRoot: root}
			p, e := ReadPendingMutation(ctx, root, "worker")
			if e != nil || !p.Pending || p.Operation != "create" {
				t.Fatal(p, e)
			}
			r, e := rt.ReviewCreateIntent(ctx, "worker", pin)
			good := mode == "absent" || mode == "present"
			if (e == nil) != good || r.RecoveryAuthorized || r.OriginalProcessAbsent || r.CgroupAbsenceVerified || !r.RecoveryRequired {
				t.Fatal(r, e)
			}
			if good && (!r.OriginalCreateIntentVerified || r.RuntimeMetadataPresent != (mode == "present")) {
				t.Fatal(r)
			}
			after, e := os.ReadFile(marker)
			if e != nil || string(after) != string(raw) {
				t.Fatal("marker changed")
			}
		})
	}
}
