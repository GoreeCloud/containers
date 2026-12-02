package volume

import (
	"context"
	"errors"
	"os"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

// ExportAttachment publishes an independently verified private copy of a
// reserved volume. It never consumes a mount reservation or grants access
// to the original tree. The destination must be a separate dedicated store.
func ExportAttachment(ctx context.Context, store, pin, instance, plan, parent, name string) (BackupReport, error) {
	return exportAttachment(ctx, store, pin, instance, plan, parent, name, nil)
}

type TargetCheckpoint struct {
	BackupReport
	ReservationSHA256      string `json:"reservationSHA256"`
	TargetContractVerified bool   `json:"targetContractVerified"`
	ReservationRetained    bool   `json:"reservationRetained"`
	MountAuthorized        bool   `json:"mountAuthorized"`
}

// CheckpointTargetAttachment copies a quiesced v2 reservation to a distinct
// private backup destination. Never consumes the reservation, releases its
// exclusion, changes guest ownership, or authorizes a mount.
func CheckpointTargetAttachment(ctx context.Context, store, pin, instance, plan, id, target, mode, parent, name string) (TargetCheckpoint, error) {
	if !validGuestTarget(id, target, mode) {
		return TargetCheckpoint{}, errors.New("exact target contract required")
	}
	r, e := exportAttachment(ctx, store, pin, instance, plan, parent, name, &targetExpectation{instance, plan, id, target, mode})
	if e != nil {
		return TargetCheckpoint{}, e
	}
	return TargetCheckpoint{BackupReport: r, ReservationSHA256: pin, TargetContractVerified: true, ReservationRetained: true}, nil
}

func exportAttachment(ctx context.Context, store, pin, instance, plan, parent, name string, want *targetExpectation) (BackupReport, error) {
	var empty BackupReport
	if ctx == nil || !validPin(pin) || !logicalID.MatchString(instance) || !validPin(plan) || !validID.MatchString(name) || !separate(store, parent) {
		return empty, errors.New("exact reservation, logical instance, plan and separate private export destination required")
	}
	source, e := open(store)
	if e != nil {
		return empty, e
	}
	defer source.Close()
	dest, e := open(parent)
	if e != nil {
		return empty, e
	}
	defer dest.Close()
	unlock, e := lockCopyParents(ctx, source, dest)
	if e != nil {
		return empty, e
	}
	defer unlock()
	count, e := countLocked(ctx, dest)
	if e != nil || count >= MaxVolumes {
		return empty, errors.New("export destination unavailable or full")
	}
	rec, marker, e := readAttachment(source, pin)
	if e != nil {
		return empty, e
	}
	if rec.InstanceID != instance || rec.InstancePlanSHA256 != plan {
		return empty, errors.New("reservation does not match intended instance plan")
	}
	if want == nil {
		if rec.Version != 1 {
			return empty, errors.New("target-bound reservation requires exact checkpoint contract")
		}
	} else if rec.Version != 2 || rec.VolumeID != want.id || rec.GuestTarget != want.target || rec.AccessMode != want.mode {
		return empty, errors.New("attachment target contract mismatch")
	}
	before, e := source.Lstat(rec.VolumeID)
	if e != nil || !privateDir(before) {
		return empty, errors.New("reserved volume unavailable")
	}
	payload, e := source.OpenRoot(rec.VolumeID)
	if e != nil {
		return empty, e
	}
	defer payload.Close()
	sm, e := rootMount(source)
	if e != nil {
		return empty, e
	}
	pm, e := rootMount(payload)
	if e != nil || sm != pm {
		return empty, errors.New("reserved volume crosses mount boundary")
	}
	storeInfo, e := source.Stat(".")
	if e != nil {
		return empty, e
	}
	check := func() error {
		current, e := os.Lstat(store)
		if e != nil || !privateDir(current) || !os.SameFile(storeInfo, current) {
			return errors.New("reserved store changed")
		}
		sd, si, vd, vi, e := attachmentIdentity(source, rec.VolumeID)
		if e != nil || sd != rec.StoreDevice || si != rec.StoreInode || vd != rec.VolumeDevice || vi != rec.VolumeInode {
			return errors.New("reserved identity changed")
		}
		current, e = source.Lstat(rec.VolumeID)
		if e != nil || !samePayload(before, current) {
			return errors.New("reserved payload changed")
		}
		anchored, e := payload.Stat(".")
		if e != nil || !samePayload(before, anchored) {
			return errors.New("reserved payload anchor changed")
		}
		again, after, e := readAttachment(source, pin)
		if e != nil || again != rec || !regularinput.SameRevision(marker, after) {
			return errors.New("reservation changed")
		}
		return ctx.Err()
	}
	// Verify the independently reserved content before creating a stage.
	if e = check(); e != nil {
		return empty, e
	}
	initial, e := copyPayload(ctx, payload, nil)
	if e != nil || initial.ContentSHA256 != rec.ContentSHA256 {
		return empty, errors.New("reserved payload no longer matches initial checkpoint")
	}
	return publishCopy(ctx, payload, dest, parent, name, rec.ContentSHA256, false, check)
}
