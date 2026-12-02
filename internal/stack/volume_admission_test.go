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
