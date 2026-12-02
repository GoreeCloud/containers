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
	if rec.Version != 1 || rec.InstanceID != instance || rec.InstancePlanSHA256 != plan {
		return empty, errors.New("reservation does not match intended instance plan")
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
	return publishCopy(ctx, payload, dest, parent, name, rec.ContentSHA256, false, check)
}
