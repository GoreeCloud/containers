package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Only a subprocess of this test binary is killed. The action never calls
// an OCI runtime, touches production data, or starts a guest.
func TestJournalCrashChild(t *testing.T) {
	if os.Getenv("GC_TEST_JOURNAL_CRASH_CHILD") != "1" {
		return
	}
	root := os.Getenv("GC_TEST_JOURNAL_CRASH_ROOT")
	if !filepath.IsAbs(root) || filepath.Base(root) != "goreecloud-containers" {
		t.Fatal("fixture root required")
	}
	err := WithContainerLock(context.Background(), root, "crash-fixture", func() error {
		_, e := RunJournaledMutation(context.Background(), root, "crash-fixture", "create", func() ([]byte, error) {
			fmt.Println("DURABLE_INTENT_READY")
			// Wait for the parent to terminate this exact subprocess. A watchdog
			// prevents an orphan test from waiting indefinitely if the parent fails.
			time.Sleep(20 * time.Second)
			return nil, errors.New("fixture watchdog expired")
		})
		return e
	})
	t.Fatal("crash child unexpectedly returned", err)
}

func TestJournalSurvivesActualProcessDeath(t *testing.T) {
	root := journalFixture(t)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestJournalCrashChild$")
	cmd.Env = append(os.Environ(), "GC_TEST_JOURNAL_CRASH_CHILD=1", "GC_TEST_JOURNAL_CRASH_ROOT="+root)
	stdout, e := cmd.StdoutPipe()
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
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if scanner.Text() == "DURABLE_INTENT_READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("child never reached durable intent")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	marker := filepath.Join(root, "journal", "crash-fixture.pending")
	before, e := os.ReadFile(marker)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := ReadPendingMutation(ctx, root, "crash-fixture")
	if e != nil || !pending.Pending || pending.Operation != "create" {
		t.Fatal(pending, e)
	}
	blocked, cancelLock := context.WithTimeout(ctx, 150*time.Millisecond)
	e = WithContainerLock(blocked, root, "crash-fixture", func() error { t.Error("lock entered while child alive"); return nil })
	cancelLock()
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("child did not hold cooperative lock", e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	waited = true
	if e == nil || cmd.ProcessState.Success() {
		t.Fatal("child did not terminate abnormally")
	}
	ran := false
	e = WithContainerLock(ctx, root, "crash-fixture", func() error {
		_, e := RunJournaledMutation(ctx, root, "crash-fixture", "delete", func() ([]byte, error) { ran = true; return nil, nil })
		return e
	})
	if !errors.Is(e, ErrUnresolvedMutation) || ran {
		t.Fatal("post-crash mutation admitted", e, ran)
	}
	after, e := os.ReadFile(marker)
	if e != nil || string(after) != string(before) {
		t.Fatal("durable intent changed", e)
	}
	pending, e = ReadPendingMutation(ctx, root, "crash-fixture")
	if e != nil || !pending.Pending || !pending.RecoveryRequired {
		t.Fatal(pending, e)
	}
	// Other fixture IDs are not blocked by the dead child's per-ID lock.
	e = WithContainerLock(ctx, root, "unrelated-fixture", func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
}
