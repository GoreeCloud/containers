package volume

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"io"
	"os"
	"syscall"
)

type UseRecoveryReport struct {
	UseReport
	OriginalExpectedSHA256 string `json:"originalExpectedSHA256"`
	UseSHA256              string `json:"useSHA256"`
	RecoveryIntentSHA256   string `json:"recoveryIntentSHA256"`
}

// readPinnedUseRecord reads private canonical evidence with an independent pin.
func readPinnedUseRecord(root *os.Root, name, pin string) ([]byte, os.FileInfo, error) {
	i, e := root.Lstat(name)
	if e != nil || !safePayload(i) || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() < 1 || i.Size() > 8192 {
		return nil, nil, errors.New("private bounded evidence required")
	}
	f, e := regularinput.Open(root, name, i)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 8193))
	st, se := f.Stat()
	now, ne := root.Lstat(name)
	if e != nil || se != nil || ne != nil || int64(len(raw)) != i.Size() || !regularinput.SameRevision(i, st) || !regularinput.SameRevision(i, now) || attachmentDigest(raw) != pin {
		return nil, nil, errors.New("evidence changed or pin mismatch")
	}
	return raw, i, nil
}

// RecoverCompletedUse requires both original markers. Runtime absence must
// be independently verified by the trusted caller. No runtime action, data
// rewrite, stale-marker reset, or unverified final digest is permitted.
func RecoverCompletedUse(ctx context.Context, store, run, usePin, finalPin string, verify func(UseContract) error, record func(UseContract, UseRecoveryReport) error) (UseRecoveryReport, error) {
	r := UseRecoveryReport{UseReport: UseReport{RecoveryReviewRequired: true}, RecoveryIntentSHA256: usePin}
	if ctx == nil || verify == nil || record == nil || !validPin(usePin) || !validPin(finalPin) || !separate(store, run) {
		return r, errors.New("exact recovery pins and separate roots required")
	}
	root, e := open(store)
	if e != nil {
		return r, e
	}
	defer root.Close()
	guard, e := lockStore(ctx, root, syscall.LOCK_EX)
	if e != nil {
		return r, e
	}
	defer guard.Close()
	raw, info, e := readPinnedUseRecord(root, attachmentUseMarker, usePin)
	if e != nil {
		return r, e
	}
	var c UseContract
	if json.Unmarshal(raw, &c) != nil {
		return r, errors.New("invalid use intent")
	}
	canonical, e := json.Marshal(c)
	if e != nil || !bytes.Equal(raw, canonical) || c.Store != store || c.UseDirectory != run || !validPin(c.ReservationSHA256) || !validPin(c.UseSHA256) || !validPin(c.FinalSHA256) || !validPin(c.PlanSHA256) || !logicalID.MatchString(c.InstanceID) || !validGuestTarget(c.VolumeID, c.Target, c.Mode) {
		return r, errors.New("invalid exact recovery contract")
	}
	rec, marker, e := readAttachment(root, c.ReservationSHA256)
	if e != nil || rec.Version != 2 || rec.InstanceID != c.InstanceID || rec.InstancePlanSHA256 != c.PlanSHA256 || rec.VolumeID != c.VolumeID || rec.GuestTarget != c.Target || rec.AccessMode != c.Mode {
		return r, errors.New("original reservation required")
	}
	if c.Mode == "ro" && (finalPin != rec.ContentSHA256 || c.FinalSHA256 != rec.ContentSHA256) {
		return r, errors.New("read-only data must remain unchanged")
	}
	r.InitialSHA256 = rec.ContentSHA256
	r.OriginalExpectedSHA256 = c.FinalSHA256
	r.UseSHA256 = c.UseSHA256
	runRoot, e := open(run)
	if e != nil {
		return r, e
	}
	defer runRoot.Close()
	_, descriptor, e := readPinnedUseRecord(runRoot, "use.json", c.UseSHA256)
	if e != nil {
		return r, e
	}
	check := func() error {
		if e := checkAttachmentStore(root, store); e != nil {
			return e
		}
		if e := checkAttachmentStore(runRoot, run); e != nil {
			return e
		}
		_, i, e := readPinnedUseRecord(runRoot, "use.json", c.UseSHA256)
		if e != nil || !regularinput.SameRevision(descriptor, i) {
			return errors.New("descriptor changed")
		}
		_, i, e = readPinnedUseRecord(root, attachmentUseMarker, usePin)
		if e != nil || !regularinput.SameRevision(info, i) {
			return errors.New("intent changed")
		}
		current, i, e := readAttachment(root, c.ReservationSHA256)
		if e != nil || current != rec || !regularinput.SameRevision(marker, i) {
			return errors.New("reservation changed")
		}
		sd, si, vd, vi, e := attachmentIdentity(root, c.VolumeID)
		if e != nil || sd != rec.StoreDevice || si != rec.StoreInode || vd != rec.VolumeDevice || vi != rec.VolumeInode {
			return errors.New("reserved identity changed")
		}
		return ctx.Err()
	}
	if e = check(); e != nil {
		return r, e
	}
	if e = verify(c); e != nil {
		return r, e
	}
	r.RuntimeCleanupVerified = true
	if _, e = fingerprintLocked(ctx, root, store, c.VolumeID, finalPin); e != nil {
		return r, e
	}
	payload, e := root.OpenRoot(c.VolumeID)
	if e != nil {
		return r, e
	}
	flushed, e := copyPayloadWithSync(ctx, payload, nil, true)
	ce := payload.Close()
	if e != nil || ce != nil || flushed.ContentSHA256 != finalPin {
		return r, errors.New("recovery durability unverified")
	}
	if _, e = fingerprintLocked(ctx, root, store, c.VolumeID, finalPin); e != nil {
		return r, e
	}
	r.FinalSHA256 = finalPin
	if e = check(); e != nil {
		return r, e
	}
	if e = verify(c); e != nil {
		return r, e
	}
	if e = record(c, r); e != nil {
		return r, e
	}
	if e = check(); e != nil {
		return r, e
	}
	// Retain an original intent pin and full contract in the separate durable
	// recovery evidence before removing either marker.
	if e = root.Remove(attachmentMarker); e != nil {
		return r, e
	}
	if e = syncAttachmentParent(root); e != nil {
		return r, e
	}
	if e = checkAttachmentStore(root, store); e != nil {
		return r, e
	}
	_, i, e := readPinnedUseRecord(root, attachmentUseMarker, usePin)
	if e != nil || !regularinput.SameRevision(info, i) {
		return r, errors.New("use changed before release")
	}
	if e = root.Remove(attachmentUseMarker); e != nil {
		return r, e
	}
	if e = syncAttachmentParent(root); e != nil {
		return r, e
	}
	if e = requireNoAttachment(root); e != nil {
		return r, e
	}
	if e = checkAttachmentStore(root, store); e != nil {
		return r, e
	}
	r.ReservationReleased = true
	r.RecoveryReviewRequired = false
	return r, nil
}
