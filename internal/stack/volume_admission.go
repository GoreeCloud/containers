package stack

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/volume"
)

// VerifyVolumeTarget recomputes the exact independently pinned plan instead
// of accepting an arbitrary well-formed logical ID and digest.
func VerifyVolumeTarget(s Spec, planPin, id string) error {
	p, e := ReviewInstancePlan(s, planPin)
	if e != nil {
		return e
	}
	matches := 0
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			if i.ID == id {
				matches++
			}
		}
	}
	if matches != 1 {
		return errors.New("volume target is not an exact instance in the reviewed plan")
	}
	return nil
}
func ReserveVolumeForPlan(ctx context.Context, s Spec, planPin, id, store, volumeID, content string) (volume.AttachmentReview, error) {
	if e := VerifyVolumeTarget(s, planPin, id); e != nil {
		return volume.AttachmentReview{}, e
	}
	return volume.PrepareAttachment(ctx, store, volumeID, content, id, planPin)
}
func ExportVolumeForPlan(ctx context.Context, s Spec, planPin, id, store, reservation, parent, name string) (volume.BackupReport, error) {
	if e := VerifyVolumeTarget(s, planPin, id); e != nil {
		return volume.BackupReport{}, e
	}
	return volume.ExportAttachment(ctx, store, reservation, id, planPin, parent, name)
}
