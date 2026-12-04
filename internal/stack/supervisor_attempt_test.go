package stack

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSupervisorDurableAttempt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(p)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	key := failureSetKey(testSupervisorPin, []string{"fixture"})
	if _, e = recordSupervisorAttempt(ctx, root, testSupervisorPin, failureSetKey(testSupervisorPin, nil)); e == nil {
		t.Fatal("empty failure set admitted")
	}
	check, e := recordSupervisorAttempt(ctx, root, testSupervisorPin, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = check(); e != nil {
		t.Fatal(e)
	}
	root.Close()
	// Independent root open represents a fresh supervisor invocation.
	next, e := os.OpenRoot(p)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if _, e = recordSupervisorAttempt(ctx, next, testSupervisorPin, key); e == nil {
		t.Fatal("replayed attempt")
	}
	if _, e = recordSupervisorAttempt(ctx, next, testSupervisorPin, failureSetKey(testSupervisorPin, []string{"other"})); e == nil {
		t.Fatal("changed set replay")
	}
	raw, e := os.ReadFile(filepath.Join(p, supervisorAttemptName))
	if e != nil || len(raw) == 0 {
		t.Fatal(e)
	}
}
func TestSupervisorIncompleteAttemptRefusesReplay(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	for _, kind := range []string{"partial", "empty", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			p := t.TempDir()
			if e := os.Chmod(p, 0700); e != nil {
				t.Fatal(e)
			}
			marker := filepath.Join(p, supervisorAttemptName)
			switch kind {
			case "partial":
				if e := os.WriteFile(marker, []byte("{"), 0600); e != nil {
					t.Fatal(e)
				}
			case "empty":
				if e := os.WriteFile(marker, nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Symlink("missing", marker); e != nil {
					t.Fatal(e)
				}
			}
			r, e := os.OpenRoot(p)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if _, e = recordSupervisorAttempt(context.Background(), r, testSupervisorPin, failureSetKey(testSupervisorPin, []string{"fixture"})); e == nil {
				t.Fatal("uncertain marker overwritten")
			}
			if _, e = os.Lstat(marker); e != nil {
				t.Fatal("evidence lost", e)
			}
		})
	}
}
func TestSupervisorAttemptMutationRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := os.OpenRoot(p)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	verify, e := recordSupervisorAttempt(context.Background(), r, testSupervisorPin, failureSetKey(testSupervisorPin, []string{"fixture"}))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(p, supervisorAttemptName), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = verify(); e == nil {
		t.Fatal("changed intent accepted")
	}
}
