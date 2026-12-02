package volume

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// VolumeSetReport describes a complete bounded store, not a live snapshot.
// Every related application must be quiesced for the whole operation.
type VolumeSetReport struct {
	BackupReport
	VolumeCount    int  `json:"volumeCount"`
	ReadOnly       bool `json:"readOnly"`
	DigestMatches  bool `json:"digestMatches"`
	WholeStoreCopy bool `json:"wholeStoreCopy"`
}

func checkSet(ctx context.Context, r *os.Root, path string, before os.FileInfo, count int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkAttachmentStore(r, path); err != nil {
		return err
	}
	now, err := r.Stat(".")
	if err != nil || !samePayload(before, now) {
		return errors.New("volume set root revision changed")
	}
	n, err := countLocked(ctx, r)
	if err != nil || n != count {
		return errors.New("volume set inventory changed")
	}
	return nil
}

// FingerprintSet includes every volume name and bounded normalized payload.
// Reject partial, reserved, staged, empty or unrecognized stores.
func FingerprintSet(ctx context.Context, store, pin string) (VolumeSetReport, error) {
	var empty VolumeSetReport
	if ctx == nil || (pin != "" && !validPin(pin)) {
		return empty, errors.New("invalid store digest")
	}
	r, e := open(store)
	if e != nil {
		return empty, e
	}
	defer r.Close()
	lock, e := lockStore(ctx, r, syscall.LOCK_SH)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	before, e := r.Stat(".")
	if e != nil {
		return empty, e
	}
	n, e := countLocked(ctx, r)
	if e != nil || n == 0 {
		return empty, errors.New("complete nonempty volume set required")
	}
	a, e := copyPayload(ctx, r, nil)
	if e != nil {
		return empty, e
	}
	b, e := copyPayload(ctx, r, nil)
	if e != nil || a != b {
		return empty, errors.New("volume set changed between observations")
	}
	if e = checkSet(ctx, r, store, before, n); e != nil {
		return empty, e
	}
	if pin != "" && a.ContentSHA256 != pin {
		return empty, errors.New("volume set digest mismatch")
	}
	return VolumeSetReport{BackupReport: a, VolumeCount: n, ReadOnly: true, DigestMatches: pin != "", WholeStoreCopy: true}, nil
}

// CopySet atomically publishes an entire independently pinned, quiesced
// store under one new name in a dedicated separate parent. Never merge or
// replace volumes in an existing destination. Restore is the same copy
// with explicit restored metadata. Existing single-volume semantics stay.
func CopySet(ctx context.Context, source, pin, parent, name string, restore bool) (VolumeSetReport, error) {
	var empty VolumeSetReport
	if ctx == nil || !validPin(pin) || !validID.MatchString(name) || !separate(source, parent) {
		return empty, errors.New("separate pinned volume set and fresh destination required")
	}
	src, e := open(source)
	if e != nil {
		return empty, e
	}
	defer src.Close()
	dst, e := open(parent)
	if e != nil {
		return empty, e
	}
	defer dst.Close()
	unlock, e := lockCopyParents(ctx, src, dst)
	if e != nil {
		return empty, e
	}
	defer unlock()
	before, e := src.Stat(".")
	if e != nil {
		return empty, e
	}
	n, e := countLocked(ctx, src)
	if e != nil || n == 0 {
		return empty, errors.New("complete nonempty volume set required")
	}
	dn, e := countLocked(ctx, dst)
	if e != nil || dn >= MaxVolumes {
		return empty, errors.New("destination parent unavailable or full")
	}
	// The full store is hashed before writing, so an incorrect pin never
	// allocates staging. publishCopy independently checks it again.
	original, e := copyPayload(ctx, src, nil)
	if e != nil {
		return empty, e
	}
	if original.ContentSHA256 != pin {
		return empty, errors.New("volume set digest mismatch")
	}
	check := func() error { return checkSet(ctx, src, source, before, n) }
	r, e := publishCopy(ctx, src, dst, parent, name, pin, restore, check)
	if e != nil {
		return empty, e
	}
	return VolumeSetReport{BackupReport: r, VolumeCount: n, DigestMatches: true, WholeStoreCopy: true}, nil
}
