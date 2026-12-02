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
