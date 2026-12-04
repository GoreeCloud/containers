package stack

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/containers/internal/engine"
)

func TestLivePartialLaunchRollback(t *testing.T) {
	w := os.Getenv("GC_LIVE_PARTIAL_ROLLBACK")
	if w == "" {
		t.Skip("explicit bounded native fixture required")
	}
	if !regexp.MustCompile(`^/tmp/gc-vps-canary\.[A-Za-z0-9]{8}$`).MatchString(w) || w != os.Getenv("GC_VPS_STACK_WORKSPACE") || os.Getenv("GC_REQUIRE_STAGING_SCOPE") != "1" {
		t.Fatal("invalid fixture scope")
	}
	if _, e := privateExerciseDir(w); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	if e := engine.VerifyManagedStaging(ctx); e != nil {
		t.Fatal(e)
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		t.Fatal(e)
	}
	s, e := Load(filepath.Join(w, "stack.json"))
	if e != nil {
		t.Fatal(e)
	}
	admission := filepath.Join(w, "admission.json")
	raw, e := os.ReadFile(filepath.Join(w, "admission.pin"))
	if e != nil {
		t.Fatal(e)
	}
	pin := string(raw)
	parent := filepath.Join(w, "sessions")
	leases := filepath.Join(w, "leases")
	var dir, pre string
	var pins []string
	if os.Getenv("GC_TEST_CONTROLLER_CRASH") == "1" {
		dir, pre, pins = crashPartialLaunch(t, ctx, w)
	} else {
		stop := errors.New("controlled test interruption before second create intent")
		report, e := runExerciseWithBoundary(ctx, s, admission, pin, filepath.Join(w, "store"), parent, bin, true, leases, func(ev exerciseEvent) error {
			if ev.Phase == "create-intent" && ev.Wave == 1 {
				return stop
			}
			return nil
		})
		if !errors.Is(e, stop) || report.CompletedWaves != 1 || len(report.LaunchCheckpointSHA256) != 1 || !report.RecoveryReviewRequired || report.ReceiptSHA256 != "" {
			t.Fatal(report, e)
		}
		dir, pre, pins = report.SessionDirectory, report.PrelaunchSHA256, report.LaunchCheckpointSHA256
	}
	if _, e = os.Stat(filepath.Join(parent, "active-session")); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, "local-receipt.json")); !os.IsNotExist(e) {
		t.Fatal("unexpected final receipt")
	}
	r, e := ReviewPartialLaunch(ctx, s, admission, pin, dir, bin, pre, pins)
	if e != nil || !r.EvidenceVerified || !r.ReadOnly || r.BoundRunning != 2 || r.CompletedWaves != 1 || r.RecoveryAuthorized || !r.RecoveryReviewRequired {
		t.Fatal(r, e)
	}
	if _, e = RollbackPartialLaunch(ctx, s, admission, pin, dir, bin, pre, []string{"sha256:" + strings.Repeat("0", 64)}); e == nil {
		t.Fatal("wrong pin rollback accepted")
	}
	if _, e = os.Stat(filepath.Join(dir, "partial-rollback-intent")); !os.IsNotExist(e) {
		t.Fatal("wrong pin created intent")
	}
	r, e = RollbackPartialLaunch(ctx, s, admission, pin, dir, bin, pre, pins)
	if e != nil || !r.EvidenceVerified || !r.CleanupVerified || !r.ReservationReleased || r.RecoveryReviewRequired || r.DeploymentAuthorized {
		t.Fatal(r, e)
	}
	if _, e = RollbackPartialLaunch(ctx, s, admission, pin, dir, bin, pre, pins); e == nil {
		t.Fatal("rollback replay accepted")
	}
	if _, e = os.Stat(filepath.Join(dir, "partial-rollback-complete")); e != nil {
		t.Fatal(e)
	}
	rt, e := engine.New(bin, filepath.Join(dir, "runtime", "goreecloud-containers"), nil)
	if e != nil {
		t.Fatal(e)
	}
	inv, e := rt.Inventory(ctx)
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != 0 {
		t.Fatal(inv, e)
	}
	t.Log("LIVE_ORIGINAL_BOUND_PARTIAL_ROLLBACK_PASS")
}
