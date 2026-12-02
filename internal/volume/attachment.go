package volume

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

const attachmentMarker = ".gc-attachment-review"

var logicalID = regexp.MustCompile("^gc-[0-9a-f]{40}$")

type attachmentRecord struct {
	Version            int    `json:"version"`
	VolumeID           string `json:"volumeID"`
	ContentSHA256      string `json:"contentSHA256"`
	InstanceID         string `json:"instanceID"`
	InstancePlanSHA256 string `json:"instancePlanSHA256"`
	StoreDevice        uint64 `json:"storeDevice"`
	StoreInode         uint64 `json:"storeInode"`
	VolumeDevice       uint64 `json:"volumeDevice"`
	VolumeInode        uint64 `json:"volumeInode"`
}
type AttachmentReview struct {
	ReadOnly               bool   `json:"readOnly"`
	ReservationSHA256      string `json:"reservationSHA256"`
	ReservationPresent     bool   `json:"reservationPresent"`
	ContentVerified        bool   `json:"contentVerified"`
	Cancelled              bool   `json:"cancelled"`
	MountAuthorized        bool   `json:"mountAuthorized"`
	Mounted                bool   `json:"mounted"`
	RuntimeBindingVerified bool   `json:"runtimeBindingVerified"`
}

func requireNoAttachment(r *os.Root) error {
	if _, e := r.Lstat(attachmentMarker); !os.IsNotExist(e) {
		return errors.New("volume attachment reservation exists or is uncertain; review required")
	}
	return nil
}
func attachmentIdentity(r *os.Root, id string) (uint64, uint64, uint64, uint64, error) {
	a, e := r.Stat(".")
	if e != nil || !privateDir(a) {
		return 0, 0, 0, 0, errors.New("private store required")
	}
	b, e := r.Lstat(id)
	if e != nil || !privateDir(b) {
		return 0, 0, 0, 0, errors.New("private volume required")
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	if !ok || !ok2 {
		return 0, 0, 0, 0, errors.New("attachment identity unavailable")
	}
	return uint64(x.Dev), x.Ino, uint64(y.Dev), y.Ino, nil
}

// Verify the caller-visible store still names the opened private root.
func checkAttachmentStore(r *os.Root, store string) error {
	resolved, e := filepath.EvalSymlinks(store)
	if e != nil || resolved != store {
		return errors.New("attachment store path changed")
	}
	anchored, e := r.Stat(".")
	if e != nil || !privateDir(anchored) {
		return errors.New("attachment store anchor unavailable")
	}
	current, e := os.Lstat(store)
	if e != nil || !privateDir(current) || !os.SameFile(anchored, current) {
		return errors.New("attachment store path changed")
	}
	return nil
}
func attachmentDigest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
func syncAttachmentParent(r *os.Root) error {
	f, e := r.Open(".")
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}
func readAttachment(r *os.Root, pin string) (attachmentRecord, os.FileInfo, error) {
	var empty attachmentRecord
	i, e := r.Lstat(attachmentMarker)
	if e != nil || i == nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() <= 0 || i.Size() > 4096 {
		return empty, nil, errors.New("private complete attachment reservation required")
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return empty, nil, errors.New("unsafe attachment reservation")
	}
	f, e := regularinput.Open(r, attachmentMarker, i)
	if e != nil {
		return empty, nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || int64(len(raw)) != i.Size() || attachmentDigest(raw) != pin {
		return empty, nil, errors.New("attachment reservation pin mismatch")
	}
	after, e := r.Lstat(attachmentMarker)
	opened, oe := f.Stat()
	if e != nil || oe != nil || !regularinput.SameRevision(i, after) || !regularinput.SameRevision(i, opened) {
		return empty, nil, errors.New("attachment reservation changed")
	}
	var rec attachmentRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&rec); e != nil {
		return empty, nil, e
	}
	canonical, e := json.Marshal(rec)
	// Exact canonical record rejects duplicates, unknown fields, trailing data.
	if e != nil || !bytes.Equal(canonical, raw) || rec.Version != 1 || !validID.MatchString(rec.VolumeID) || !validPin(rec.ContentSHA256) || !validPin(rec.InstancePlanSHA256) || !logicalID.MatchString(rec.InstanceID) || rec.StoreInode == 0 || rec.VolumeInode == 0 {
		return empty, nil, errors.New("invalid attachment reservation")
	}
	return rec, i, nil
}

// PrepareAttachment reserves an entire private store against cooperating
// store operations before any future attachment. It never mounts or grants
// runtime access. No executor consumes this version of the reservation.
func PrepareAttachment(ctx context.Context, store, id, content, instance, plan string) (AttachmentReview, error) {
	var empty AttachmentReview
	if ctx == nil || !validID.MatchString(id) || !validPin(content) || !logicalID.MatchString(instance) || !validPin(plan) {
		return empty, errors.New("exact volume, content, logical instance and plan pins required")
	}
	r, e := open(store)
	if e != nil {
		return empty, e
	}
	defer r.Close()
	guard, e := lockStore(ctx, r, syscall.LOCK_EX)
	if e != nil {
		return empty, e
	}
	defer guard.Close()
	if _, e = countLocked(ctx, r); e != nil {
		return empty, e
	}
	sd, si, vd, vi, e := attachmentIdentity(r, id)
	if e != nil {
		return empty, e
	}
	if _, e = fingerprintLocked(ctx, r, store, id, content); e != nil {
		return empty, e
	}
	ad, ai, bd, bi, e := attachmentIdentity(r, id)
	if e != nil || sd != ad || si != ai || vd != bd || vi != bi {
		return empty, errors.New("attachment source identity changed")
	}
	rec := attachmentRecord{1, id, content, instance, plan, sd, si, vd, vi}
	raw, e := json.Marshal(rec)
	if e != nil {
		return empty, e
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if e = checkAttachmentStore(r, store); e != nil {
		return empty, e
	}
	f, e := r.OpenFile(attachmentMarker, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return empty, e
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return empty, errors.New("attachment reservation incomplete; preserve evidence")
	}
	if e = syncAttachmentParent(r); e != nil {
		return empty, errors.New("attachment reservation durability uncertain; preserve evidence")
	}
	pin := attachmentDigest(raw)
	if _, _, e = readAttachment(r, pin); e != nil {
		return empty, e
	}
	if e = checkAttachmentStore(r, store); e != nil {
		return empty, errors.New("reservation published in changed store; preserve evidence")
	}
	ad, ai, bd, bi, e = attachmentIdentity(r, id)
	if e != nil || sd != ad || si != ai || vd != bd || vi != bi {
		return empty, errors.New("reservation source changed after publication; preserve evidence")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	return AttachmentReview{ReservationSHA256: pin, ReservationPresent: true, ContentVerified: true}, nil
}

// ReviewAttachment rechecks an unchanged pre-attachment record and volume.
// Cancel is explicitly limited to this non-executable reservation version.
func ReviewAttachment(ctx context.Context, store, pin string, cancel bool) (AttachmentReview, error) {
	var empty AttachmentReview
	if ctx == nil || !validPin(pin) {
		return empty, errors.New("exact reservation pin required")
	}
	r, e := open(store)
	if e != nil {
		return empty, e
	}
	defer r.Close()
	mode := syscall.LOCK_SH
	if cancel {
		mode = syscall.LOCK_EX
	}
	guard, e := lockStore(ctx, r, mode)
	if e != nil {
		return empty, e
	}
	defer guard.Close()
	rec, before, e := readAttachment(r, pin)
	if e != nil {
		return empty, e
	}
	sd, si, vd, vi, e := attachmentIdentity(r, rec.VolumeID)
	if e != nil || sd != rec.StoreDevice || si != rec.StoreInode || vd != rec.VolumeDevice || vi != rec.VolumeInode {
		return empty, errors.New("reserved volume identity changed")
	}
	if _, e = fingerprintLocked(ctx, r, store, rec.VolumeID, rec.ContentSHA256); e != nil {
		return empty, e
	}
	sd, si, vd, vi, e = attachmentIdentity(r, rec.VolumeID)
	if e != nil || sd != rec.StoreDevice || si != rec.StoreInode || vd != rec.VolumeDevice || vi != rec.VolumeInode {
		return empty, errors.New("reserved volume identity changed")
	}
	confirmed, after, e := readAttachment(r, pin)
	if e != nil || confirmed != rec || !regularinput.SameRevision(before, after) {
		return empty, errors.New("reservation changed during review")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if e = checkAttachmentStore(r, store); e != nil {
		return empty, e
	}
	result := AttachmentReview{ReadOnly: !cancel, ReservationSHA256: pin, ReservationPresent: true, ContentVerified: true}
	if !cancel {
		return result, nil
	}
	if e = r.Remove(attachmentMarker); e != nil {
		return empty, e
	}
	if e = syncAttachmentParent(r); e != nil {
		return empty, errors.New("reservation cancellation durability uncertain; review required")
	}
	if e = requireNoAttachment(r); e != nil {
		return empty, e
	}
	if e = checkAttachmentStore(r, store); e != nil {
		return empty, errors.New("reservation removal in changed store; review required")
	}
	result.ReservationPresent = false
	result.Cancelled = true
	return result, nil
}
