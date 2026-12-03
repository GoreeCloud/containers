package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A fresh test subprocess is the only process terminated. No OCI binary is
// invoked; this verifies the durable journal protocol, not runtime death.
func TestCreateDispatchCrashChild(t *testing.T) {
	mode := os.Getenv("GC_TEST_CREATE_DISPATCH_CHILD")
	if mode == "" {
		return
	}
	if mode != "intent" && mode != "dispatch" {
		t.Fatal("invalid fixture mode")
	}
	root := os.Getenv("GC_TEST_CREATE_DISPATCH_ROOT")
	bundle := os.Getenv("GC_TEST_CREATE_DISPATCH_BUNDLE")
	if !filepath.IsAbs(root) || filepath.Base(root) != "goreecloud-containers" || !filepath.IsAbs(bundle) {
		t.Fatal("private fixture required")
	}
	ctx := context.Background()
	v, e := captureCreateIntent(ctx, root, "crash-fixture", bundle, true)
	if e != nil {
		t.Fatal(e)
	}
	wait := func() error {
		fmt.Println("CREATE_BOUNDARY_READY")
		time.Sleep(20 * time.Second)
		return errors.New("fixture watchdog expired")
	}
	e = WithContainerLock(ctx, root, "crash-fixture", func() error {
		var hook func() error
		if mode == "intent" {
			hook = wait
		}
		_, err := runJournaledMutationAtBoundary(ctx, root, "crash-fixture", "create", nil, &v, nil, func() ([]byte, error) {
			if mode != "dispatch" {
				t.Fatal("unexpected action")
			}
			return nil, wait()
		}, hook)
		return err
	})
	t.Fatal("child returned", e)
}

func TestCreateDispatchProcessDeath(t *testing.T) {
	for _, mode := range []string{"intent", "dispatch"} {
		t.Run(mode, func(t *testing.T) {
			root := journalFixture(t)
			bundle := t.TempDir()
			if e := os.WriteFile(filepath.Join(bundle, "config.json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
			exe, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCreateDispatchCrashChild$")
			cmd.Env = append(os.Environ(), "GC_TEST_CREATE_DISPATCH_CHILD="+mode, "GC_TEST_CREATE_DISPATCH_ROOT="+root, "GC_TEST_CREATE_DISPATCH_BUNDLE="+bundle)
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			waited := false
			defer func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			ready := make(chan bool, 1)
			go func() {
				s := bufio.NewScanner(out)
				for s.Scan() {
					if s.Text() == "CREATE_BOUNDARY_READY" {
						ready <- true
						return
					}
				}
				ready <- false
			}()
			select {
			case yes := <-ready:
				if !yes {
					t.Fatal("boundary not reached")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			marker := filepath.Join(root, "journal/crash-fixture.pending")
			raw, e := os.ReadFile(marker)
			if e != nil {
				t.Fatal(e)
			}
			var rec journalRecord
			if json.Unmarshal(raw, &rec) != nil || !validJournalRecord(rec, "crash-fixture") {
				t.Fatal("invalid marker")
			}
			want := 3
			if mode == "intent" {
				want = 5
			}
			if rec.Version != want {
				t.Fatal("wrong boundary version", rec.Version)
			}
			lockctx, stop := context.WithTimeout(ctx, 120*time.Millisecond)
			e = WithContainerLock(lockctx, root, "crash-fixture", func() error { t.Error("lock entered during child"); return nil })
			stop()
			if !errors.Is(e, context.DeadlineExceeded) {
				t.Fatal(e)
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			e = cmd.Wait()
			waited = true
			if e == nil || cmd.ProcessState.Success() {
				t.Fatal("expected abnormal exit")
			}
			again, e := os.ReadFile(marker)
			if e != nil || string(again) != string(raw) {
				t.Fatal("marker changed", e)
			}
			report, e := (&Engine{StateRoot: root}).CancelUndispatchedCreate(ctx, "crash-fixture", volumeDigest(raw))
			if mode == "intent" {
				if e != nil || !report.Archived || !report.JournalCleared || report.RuntimeInvoked {
					t.Fatal(report, e)
				}
			} else {
				if e == nil || report.JournalCleared {
					t.Fatal("dispatched marker cleared")
				}
				b, e := os.ReadFile(marker)
				if e != nil || string(b) != string(raw) {
					t.Fatal("marker changed", e)
				}
			}
		})
	}
}
