package stack

import (
	"context"
	"github.com/GoreeCloud/containers/internal/volume"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanBoundVolumeExport(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	s, _ := policyFixture(t)
	p, e := PlanInstances(s)
	if e != nil {
		t.Fatal(e)
	}
	id := p.StartWaves[0].Instances[0].ID
	ctx := context.Background()
	store, dest := t.TempDir(), t.TempDir()
	for _, d := range []string{store, dest} {
		if e = os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = volume.Create(ctx, store, "data"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(store, "data", "payload"), []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := volume.Fingerprint(ctx, store, "data", "")
	if e != nil {
		t.Fatal(e)
	}
	foreign := "gc-" + strings.Repeat("0", 40)
	if _, e = ReserveVolumeForPlan(ctx, s, p.PlanSHA256, foreign, store, "data", f.ContentSHA256); e == nil {
		t.Fatal("foreign reservation admitted")
	}
	if _, e = ReserveVolumeForPlan(ctx, s, "sha256:"+strings.Repeat("0", 64), id, store, "data", f.ContentSHA256); e == nil {
		t.Fatal("stale plan admitted")
	}
	r, e := ReserveVolumeForPlan(ctx, s, p.PlanSHA256, id, store, "data", f.ContentSHA256)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ExportVolumeForPlan(ctx, s, p.PlanSHA256, foreign, store, r.ReservationSHA256, dest, "copy"); e == nil {
		t.Fatal("foreign export admitted")
	}
	result, e := ExportVolumeForPlan(ctx, s, p.PlanSHA256, id, store, r.ReservationSHA256, dest, "copy")
	if e != nil || result.ContentSHA256 != f.ContentSHA256 || result.MountVerified {
		t.Fatal(result, e)
	}
	if _, e = volume.ReviewAttachment(ctx, store, r.ReservationSHA256, true); e != nil {
		t.Fatal(e)
	}
}

func TestVersionedVolumeTargetContract(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	s, _ := policyFixture(t)
	p, e := PlanInstances(s)
	if e != nil {
		t.Fatal(e)
	}
	id := p.StartWaves[0].Instances[0].ID
	ctx := context.Background()
	store, dest := t.TempDir(), t.TempDir()
	for _, d := range []string{store, dest} {
		if e = os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = volume.Create(ctx, store, "state"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(store, "state", "fixture"), []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := volume.Fingerprint(ctx, store, "state", "")
	if e != nil {
		t.Fatal(e)
	}
	for _, target := range []string{"/", "/proc", "/data", "/data/state/", "/data/../state", "/data/other", "/data/state/child", "/data//state"} {
		if _, e = ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", f.ContentSHA256, target, "rw"); e == nil {
			t.Fatal("unsafe target accepted", target)
		}
	}
	if _, e = ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", f.ContentSHA256, "/data/state", "readwrite"); e == nil {
		t.Fatal("invalid mode")
	}
	if _, e = ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, "gc-"+strings.Repeat("0", 40), store, "state", f.ContentSHA256, "/data/state", "rw"); e == nil {
		t.Fatal("foreign instance")
	}
	a, e := ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", f.ContentSHA256, "/data/state", "rw")
	if e != nil || !a.TargetContractVerified || !a.WritableRequested || a.MountAuthorized || a.Mounted || a.RuntimeBindingVerified {
		t.Fatal(a, e)
	}
	if _, e = volume.ReviewAttachment(ctx, store, a.ReservationSHA256, true); e == nil {
		t.Fatal("legacy cancellation accepted")
	}
	if _, e = ExportVolumeForPlan(ctx, s, p.PlanSHA256, id, store, a.ReservationSHA256, dest, "export"); e == nil {
		t.Fatal("legacy export accepted")
	}
	if _, e = ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", a.ReservationSHA256, "/data/state", "ro", true); e == nil {
		t.Fatal("mode substitution accepted")
	}
	if _, e = ReviewVolumeTargetForPlan(ctx, s, "sha256:"+strings.Repeat("0", 64), id, store, "state", a.ReservationSHA256, "/data/state", "rw", true); e == nil {
		t.Fatal("stale plan accepted")
	}
	r, e := ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", a.ReservationSHA256, "/data/state", "rw", false)
	if e != nil || !r.ReadOnly || !r.TargetContractVerified || r.Cancelled {
		t.Fatal(r, e)
	}
	r, e = ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", a.ReservationSHA256, "/data/state", "rw", true)
	if e != nil || !r.Cancelled || r.ReservationPresent || r.MountAuthorized {
		t.Fatal(r, e)
	}
	b, e := ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", f.ContentSHA256, "/data/state", "rw")
	if e != nil || b.ReservationSHA256 == a.ReservationSHA256 {
		t.Fatal("generation reused", e)
	}
	if _, e = ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", a.ReservationSHA256, "/data/state", "rw", true); e == nil {
		t.Fatal("stale pin cancelled new generation")
	}
	if _, e = ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", b.ReservationSHA256, "/data/state", "rw", true); e != nil {
		t.Fatal(e)
	}
	if _, e = volume.Fingerprint(ctx, store, "state", f.ContentSHA256); e != nil {
		t.Fatal(e)
	}
}

func TestTargetCheckpointRecovery(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	s, _ := policyFixture(t)
	p, e := PlanInstances(s)
	if e != nil {
		t.Fatal(e)
	}
	id := p.StartWaves[0].Instances[0].ID
	store, backup, dest := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{store, backup, dest} {
		if e = os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = volume.Create(ctx, store, "state"); e != nil {
		t.Fatal(e)
	}
	data := filepath.Join(store, "state", "payload")
	if e = os.WriteFile(data, []byte("synthetic recovery data"), 0600); e != nil {
		t.Fatal(e)
	}
	content, e := volume.Fingerprint(ctx, store, "state", "")
	if e != nil {
		t.Fatal(e)
	}
	reservation, e := ReserveVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", content.ContentSHA256, "/data/state", "rw")
	if e != nil {
		t.Fatal(e)
	}
	pin := reservation.ReservationSHA256
	for _, x := range []struct{ plan, instance, volume, target, mode, receipt string }{
		{p.PlanSHA256, id, "state", "/data/state", "ro", pin},
		{p.PlanSHA256, id, "other", "/data/other", "rw", pin},
		{"sha256:" + strings.Repeat("0", 64), id, "state", "/data/state", "rw", pin},
		{p.PlanSHA256, "gc-" + strings.Repeat("0", 40), "state", "/data/state", "rw", pin},
		{p.PlanSHA256, id, "state", "/data/state", "rw", "sha256:" + strings.Repeat("0", 64)},
	} {
		if _, e = CheckpointVolumeTargetForPlan(ctx, s, x.plan, x.instance, store, x.volume, x.receipt, x.target, x.mode, backup, "checkpoint"); e == nil {
			t.Fatal("mismatched contract accepted")
		}
	}
	if e = os.WriteFile(data, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = CheckpointVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", pin, "/data/state", "rw", backup, "checkpoint"); e == nil {
		t.Fatal("changed data accepted")
	}
	if n, e := volume.Count(ctx, backup); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	if e = os.WriteFile(data, []byte("synthetic recovery data"), 0600); e != nil {
		t.Fatal(e)
	}
	b, e := CheckpointVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", pin, "/data/state", "rw", backup, "checkpoint")
	if e != nil || !b.TargetContractVerified || !b.ReservationRetained || b.ReservationSHA256 != pin || b.MountAuthorized || b.MountVerified || b.ApplicationConsistent || b.ContentSHA256 != content.ContentSHA256 {
		t.Fatal(b, e)
	}
	if _, e = volume.VerifyBackup(ctx, b.Directory, content.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = CheckpointVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", pin, "/data/state", "rw", backup, "checkpoint"); e == nil {
		t.Fatal("overwrite")
	}
	if _, e = volume.Fingerprint(ctx, store, "state", ""); e == nil {
		t.Fatal("reservation released")
	}
	r, e := volume.Restore(ctx, dest, "recovered", b.Directory, content.ContentSHA256)
	if e != nil || !r.Restored {
		t.Fatal(r, e)
	}
	if _, e = volume.Fingerprint(ctx, dest, "recovered", content.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewVolumeTargetForPlan(ctx, s, p.PlanSHA256, id, store, "state", pin, "/data/state", "rw", true); e != nil {
		t.Fatal(e)
	}
	if _, e = volume.Fingerprint(ctx, store, "state", content.ContentSHA256); e != nil {
		t.Fatal(e)
	}
}
