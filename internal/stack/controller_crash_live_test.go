package stack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"github.com/GoreeCloud/containers/internal/engine"
)

type crashObservation struct{ Session, Prelaunch, Wave string }

// Test-only child. A private pipe delivers original checkpoint evidence while
// the controller is alive and holding its leases. It then waits at the exact
// pre-create boundary; the parent kills and reaps only this child process.
func TestControllerCrashChild(t *testing.T) {
	w := os.Getenv("GC_LIVE_PARTIAL_ROLLBACK")
	if os.Getenv("GC_TEST_CRASH_CHILD") != "1" {
		t.Skip("private child fixture only")
	}
	if !regexp.MustCompile(`^/tmp/gc-vps-canary\.[A-Za-z0-9]{8}$`).MatchString(w) || w != os.Getenv("GC_VPS_STACK_WORKSPACE") || os.Getenv("GC_REQUIRE_STAGING_SCOPE") != "1" || os.Getenv("GC_TEST_CONTROLLER_CRASH") != "1" {
		t.Fatal("invalid crash fixture scope")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if e := engine.VerifyManagedStaging(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e := privateExerciseDir(w); e != nil {
		t.Fatal(e)
	}
	pipe := os.NewFile(3, "crash-observation")
	if pipe == nil {
		t.Fatal("observation pipe missing")
	}
	defer pipe.Close()
	info, e := pipe.Stat()
	if e != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("private pipe required")
	}
	s, e := Load(filepath.Join(w, "stack.json"))
	if e != nil {
		t.Fatal(e)
	}
	ad := filepath.Join(w, "admission.json")
	pin, e := os.ReadFile(filepath.Join(w, "admission.pin"))
	if e != nil {
		t.Fatal(e)
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		t.Fatal(e)
	}
	parent := filepath.Join(w, "sessions")
	_, e = runExerciseWithBoundary(ctx, s, ad, string(pin), filepath.Join(w, "store"), parent, bin, true, filepath.Join(w, "leases"), func(ev exerciseEvent) error {
		if ev.Phase != "create-intent" || ev.Wave != 1 {
			return nil
		}
		matches, e := filepath.Glob(filepath.Join(parent, "stack-exercise-*"))
		if e != nil || len(matches) != 1 {
			return errors.New("expected unique fresh test session")
		}
		dir := matches[0]
		root, e := os.OpenRoot(dir)
		if e != nil {
			return e
		}
		defer root.Close()
		pre, _, e := readPrivateRecord(root, "prelaunch.json", 4096)
		if e != nil {
			return e
		}
		wave, _, e := readPrivateRecord(root, "launch-wave-1.json", 64<<10)
		if e != nil {
			return e
		}
		if e = json.NewEncoder(pipe).Encode(crashObservation{dir, digestBytes(pre), digestBytes(wave)}); e != nil {
			return e
		}
		<-ctx.Done()
		return errors.New("test parent did not terminate child at boundary")
	})
	t.Fatal("crash child unexpectedly returned", e)
}

func crashPartialLaunch(t *testing.T, ctx context.Context, w string) (string, string, []string) {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	rd, wr, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer rd.Close()
	defer wr.Close()
	childCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, exe, "-test.run=^TestControllerCrashChild$", "-test.timeout=35s")
	cmd.Env = append(os.Environ(), "GC_TEST_CRASH_CHILD=1")
	cmd.ExtraFiles = []*os.File{wr}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	wr.Close()
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	var obs crashObservation
	if e = json.NewDecoder(io.LimitReader(rd, 4096)).Decode(&obs); e != nil {
		t.Fatal(e)
	}
	if filepath.Dir(obs.Session) != filepath.Join(w, "sessions") || !localSessionName.MatchString(filepath.Base(obs.Session)) || !imagePattern.MatchString(obs.Prelaunch) || !imagePattern.MatchString(obs.Wave) {
		t.Fatal("invalid original observation")
	}
	// Retain original pins in the observing parent, before killing the child.
	root, e := os.OpenRoot(w)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	raw, e := json.Marshal(obs)
	if e != nil {
		t.Fatal(e)
	}
	if e = writePrelaunchRecord(root, "controller-crash-observation.json", raw); e != nil {
		t.Fatal(e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(e, &exit) {
		t.Fatal("expected abrupt child termination", e)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("expected SIGKILL", e)
	}
	t.Log("CONTROLLER_SIGKILL_ORIGINAL_PINS_RETAINED_PASS")
	return obs.Session, obs.Prelaunch, []string{obs.Wave}
}
