package engine

import (
	"context"
	"github.com/GoreeCloud/containers/internal/volume"
	"testing"
)

func TestDelegatedVolumeExecutionDisabled(t *testing.T) {
	r, e := RunDelegatedVolumeFixture(context.Background(), volume.UseContract{}, "", "", "", "", "")
	if e == nil || !r.RecoveryReviewRequired || r.ReservationReleased || r.RunDirectory != "" {
		t.Fatal("unqualified delegated execution accepted")
	}
}
