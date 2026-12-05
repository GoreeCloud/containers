package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoreeCloud/containers/internal/volume"
)

func TestDelegatedVolumeExecutionDisabled(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "synthetic-retained-evidence")
	original := []byte("fixture evidence must remain unchanged")
	if err := os.WriteFile(marker, original, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + strings.Repeat("a", 64)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		c    volume.UseContract
	}{
		{"empty", context.Background(), volume.UseContract{}},
		{"synthetic-contract", context.Background(), volume.UseContract{
			Store: dir, VolumeID: "fixture", Target: "/data/fixture", Mode: "rw",
			ReservationSHA256: pin, PlanSHA256: pin, FinalSHA256: pin,
			UseDirectory: filepath.Join(dir, "unused"), UseSHA256: pin,
		}},
		{"cancelled", cancelled, volume.UseContract{Store: dir}},
		{"nil-context", nil, volume.UseContract{Store: dir}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := RunDelegatedVolumeFixture(tc.ctx, tc.c, dir, pin, dir, "/nonexistent/runc", pin)
			if e == nil || !strings.Contains(e.Error(), "execution disabled") ||
				!r.RecoveryReviewRequired || r.ReservationReleased || r.RuntimeCleanupVerified ||
				r.RunDirectory != "" || r.MountVerified || r.ConfinementVerified ||
				r.ReadOnlyRootVerified || r.DeploymentAuthorized ||
				r.InitialSHA256 != "" || r.FinalSHA256 != "" {
				t.Fatal("disabled delegated execution did not fail closed")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(marker) {
				t.Fatal("disabled entrypoint changed the fixture directory")
			}
			after, err := os.Stat(marker)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() ||
				!before.ModTime().Equal(after.ModTime()) {
				t.Fatal("disabled entrypoint changed retained evidence identity or metadata")
			}
			got, err := os.ReadFile(marker)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("disabled entrypoint changed retained evidence contents")
			}
		})
	}
}
