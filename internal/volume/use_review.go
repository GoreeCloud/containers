package volume

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"os"
	"syscall"
)

type InterruptedUseReview struct {
	ReadOnly               bool `json:"readOnly"`
	ReservationVerified    bool `json:"reservationVerified"`
	DescriptorVerified     bool `json:"descriptorVerified"`
	VolumeIdentityVerified bool `json:"volumeIdentityVerified"`
	OwnerIsCaller          bool `json:"ownerIsCaller"`
	BindingRecordPresent   bool `json:"bindingRecordPresent"`
	CleanupRecordPresent   bool `json:"cleanupRecordPresent"`
	RuntimeAbsenceVerified bool `json:"runtimeAbsenceVerified"`
	PayloadVerified        bool `json:"payloadVerified"`
	RecoveryReviewRequired bool `json:"recoveryReviewRequired"`
	ReleaseAuthorized      bool `json:"releaseAuthorized"`
}

// ReviewInterruptedUse verifies retained evidence without reading the payload,
// changing ownership, creating records or authorizing a release. An observed
// directory owner is not proof of a complete ownership transition.
func ReviewInterruptedUse(ctx context.Context, store, run, usePin string) (InterruptedUseReview, error) {
	r := InterruptedUseReview{ReadOnly: true, RecoveryReviewRequired: true}
	if ctx == nil || !validPin(usePin) || !separate(store, run) {
		return r, errors.New("exact private evidence required")
	}
	root, e := open(store)
	if e != nil {
		return r, e
	}
	defer root.Close()
	guard, e := lockStore(ctx, root, syscall.LOCK_SH)
	if e != nil {
		return r, e
	}
	defer guard.Close()
	raw, intent, e := readPinnedUseRecord(root, attachmentUseMarker, usePin)
	if e != nil {
		return r, e
	}
	var c UseContract
	if json.Unmarshal(raw, &c) != nil {
		return r, errors.New("invalid use intent")
	}
	canon, e := json.Marshal(c)
	if e != nil || !bytes.Equal(canon, raw) || c.Store != store || c.UseDirectory != run || !validPin(c.ReservationSHA256) || !validPin(c.UseSHA256) || !validPin(c.FinalSHA256) || !validPin(c.PlanSHA256) || !logicalID.MatchString(c.InstanceID) || !validGuestTarget(c.VolumeID, c.Target, c.Mode) {
		return r, errors.New("invalid use contract")
	}
	rec, marker, e := readAttachment(root, c.ReservationSHA256)
	if e != nil || rec.Version != 2 || rec.InstanceID != c.InstanceID || rec.InstancePlanSHA256 != c.PlanSHA256 || rec.VolumeID != c.VolumeID || rec.GuestTarget != c.Target || rec.AccessMode != c.Mode || c.Mode == "ro" && c.FinalSHA256 != rec.ContentSHA256 {
		return r, errors.New("reservation mismatch")
	}
	rr, e := open(run)
	if e != nil {
		return r, e
	}
	defer rr.Close()
	_, desc, e := readPinnedUseRecord(rr, "use.json", c.UseSHA256)
	if e != nil {
		return r, e
	}
	vi, e := root.Lstat(c.VolumeID)
	if e != nil {
		return r, e
	}
	si, e := root.Stat(".")
	if e != nil {
		return r, e
	}
	v, ok := vi.Sys().(*syscall.Stat_t)
	s, sok := si.Sys().(*syscall.Stat_t)
	if !ok || !sok || !vi.IsDir() || vi.Mode().Perm() != 0700 || vi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || uint64(v.Dev) != rec.VolumeDevice || v.Ino != rec.VolumeInode || uint64(s.Dev) != rec.StoreDevice || s.Ino != rec.StoreInode {
		return r, errors.New("reserved identity mismatch")
	}
	presence := func(name string) (bool, error) {
		i, e := rr.Lstat(name)
		if os.IsNotExist(e) {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		if !safePayload(i) || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() < 1 || i.Size() > 8192 {
			return false, errors.New("unsafe evidence record")
		}
		return true, nil
	}
	binding, e := presence("binding.json")
	if e != nil {
		return r, e
	}
	cleanup, e := presence("runtime-cleanup.json")
	if e != nil {
		return r, e
	}
	if cleanup && !binding {
		return r, errors.New("cleanup record without binding")
	}
	if e = checkAttachmentStore(root, store); e != nil {
		return r, e
	}
	if e = checkAttachmentStore(rr, run); e != nil {
		return r, e
	}
	_, i, e := readPinnedUseRecord(root, attachmentUseMarker, usePin)
	if e != nil || !regularinput.SameRevision(intent, i) {
		return r, errors.New("intent changed")
	}
	next, i, e := readAttachment(root, c.ReservationSHA256)
	if e != nil || next != rec || !regularinput.SameRevision(marker, i) {
		return r, errors.New("reservation changed")
	}
	_, i, e = readPinnedUseRecord(rr, "use.json", c.UseSHA256)
	if e != nil || !regularinput.SameRevision(desc, i) {
		return r, errors.New("descriptor changed")
	}
	i, e = root.Lstat(c.VolumeID)
	if e != nil || !sameDirectoryRevision(vi, i) {
		return r, errors.New("volume identity changed")
	}
	b, e := presence("binding.json")
	if e != nil || b != binding {
		return r, errors.New("binding evidence changed")
	}
	b, e = presence("runtime-cleanup.json")
	if e != nil || b != cleanup {
		return r, errors.New("cleanup evidence changed")
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	r.ReservationVerified = true
	r.DescriptorVerified = true
	r.VolumeIdentityVerified = true
	r.OwnerIsCaller = v.Uid == uint32(os.Geteuid()) && v.Gid == uint32(os.Getegid())
	r.BindingRecordPresent = binding
	r.CleanupRecordPresent = cleanup
	return r, nil
}

func sameDirectoryRevision(a, b os.FileInfo) bool {
	if a == nil || b == nil || !a.IsDir() || !b.IsDir() || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctim == y.Ctim && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink
}
