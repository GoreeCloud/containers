package volume

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const attachmentUseMarker = ".gc-attachment-use"

type UseContract struct {
	Store             string
	VolumeID          string
	ReservationSHA256 string
	InstanceID        string
	PlanSHA256        string
	Target            string
	Mode              string
	FinalSHA256       string
	UseDirectory      string
	UseSHA256         string
}
type UseReport struct {
	InitialSHA256          string `json:"initialSHA256"`
	FinalSHA256            string `json:"finalSHA256"`
	ReservationReleased    bool   `json:"reservationReleased"`
	RuntimeCleanupVerified bool   `json:"runtimeCleanupVerified"`
	RecoveryReviewRequired bool   `json:"recoveryReviewRequired"`
}

func requireNoAttachmentUse(r *os.Root) error {
	if _, e := r.Lstat(attachmentUseMarker); !os.IsNotExist(e) {
		return errors.New("volume use active or uncertain; recovery review required")
	}
	return nil
}

// WithReservedUse holds store-wide exclusion for a complete bounded runtime
// operation. Its internal trusted executor MUST return success only after
// verifying runtime and process absence. A failed or interrupted use cannot
// be cancelled through existing non-executable reservation commands.
func WithReservedUse(ctx context.Context, c UseContract, execute func(string, func() error) error, complete func(UseReport) error) (UseReport, error) {
	return withReservedUse(ctx, c, execute, complete, 0, 0, nil)
}

// WithReservedDelegatedFixtureUse permits an exact synthetic fixture's
// temporary owner handoff, under the same durable reservation exclusion.
// Only the trusted engine's reviewed helper may perform this transition.
func WithReservedDelegatedFixtureUse(ctx context.Context, c UseContract, uid, gid uint32, handoff func(bool) error, execute func(string, func() error) error, complete func(UseReport) error) (UseReport, error) {
	if c.VolumeID != "fixture" || c.Target != "/data/fixture" || uid < 65536 || gid < 65536 || uid == uint32(os.Geteuid()) || gid == uint32(os.Getegid()) || handoff == nil {
		return UseReport{RecoveryReviewRequired: true}, errors.New("restricted delegated fixture required")
	}
	return withReservedUse(ctx, c, execute, complete, uid, gid, handoff)
}
func withReservedUse(ctx context.Context, c UseContract, execute func(string, func() error) error, complete func(UseReport) error, uid, gid uint32, handoff func(bool) error) (UseReport, error) {
	r := UseReport{RecoveryReviewRequired: true}
	if ctx == nil || execute == nil || complete == nil || !filepath.IsAbs(c.UseDirectory) || filepath.Clean(c.UseDirectory) != c.UseDirectory || !separate(c.Store, c.UseDirectory) || !validPin(c.ReservationSHA256) || !validPin(c.PlanSHA256) || !validPin(c.FinalSHA256) || !validPin(c.UseSHA256) || !logicalID.MatchString(c.InstanceID) || !validGuestTarget(c.VolumeID, c.Target, c.Mode) {
		return r, errors.New("exact reserved use contract required")
	}
	root, e := open(c.Store)
	if e != nil {
		return r, e
	}
	defer root.Close()
	guard, e := lockStore(ctx, root, syscall.LOCK_EX)
	if e != nil {
		return r, e
	}
	defer guard.Close()
	if e = requireNoAttachmentUse(root); e != nil {
		return r, e
	}
	rec, marker, e := readAttachment(root, c.ReservationSHA256)
	if e != nil || rec.Version != 2 || rec.InstanceID != c.InstanceID || rec.InstancePlanSHA256 != c.PlanSHA256 || rec.VolumeID != c.VolumeID || rec.GuestTarget != c.Target || rec.AccessMode != c.Mode {
		return r, errors.New("exact reservation mismatch")
	}
	if c.Mode == "ro" && c.FinalSHA256 != rec.ContentSHA256 {
		return r, errors.New("read-only content pin must be unchanged")
	}
	r.InitialSHA256 = rec.ContentSHA256
	useRoot, e := open(c.UseDirectory)
	if e != nil {
		return r, e
	}
	defer useRoot.Close()
	descriptorInfo, e := useRoot.Lstat("use.json")
	if e != nil || !safePayload(descriptorInfo) || !descriptorInfo.Mode().IsRegular() || descriptorInfo.Mode().Perm() != 0600 || descriptorInfo.Size() < 1 || descriptorInfo.Size() > 8192 {
		return r, errors.New("private use descriptor required")
	}
	checkDescriptor := func() error {
		if e := checkAttachmentStore(useRoot, c.UseDirectory); e != nil {
			return e
		}
		f, e := regularinput.Open(useRoot, "use.json", descriptorInfo)
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(f, 8193))
		st, se := f.Stat()
		ce := f.Close()
		now, ne := useRoot.Lstat("use.json")
		if e != nil || se != nil || ce != nil || ne != nil || !regularinput.SameRevision(descriptorInfo, st) || !regularinput.SameRevision(descriptorInfo, now) || attachmentDigest(b) != c.UseSHA256 {
			return errors.New("use descriptor changed")
		}
		return nil
	}

	delegatedOwner := false
	checkIdentity := func() error {
		if e := checkDescriptor(); e != nil {
			return e
		}
		if e := checkAttachmentStore(root, c.Store); e != nil {
			return e
		}
		if delegatedOwner {
			v, e := root.Lstat(c.VolumeID)
			if e != nil || !v.IsDir() || v.Mode().Perm() != 0700 || v.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				return errors.New("private delegated volume required")
			}
			st, ok := v.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != uid || st.Gid != gid || uint64(st.Dev) != rec.VolumeDevice || st.Ino != rec.VolumeInode {
				return errors.New("delegated volume identity changed")
			}
			store, e := root.Stat(".")
			if e != nil {
				return e
			}
			owner, ok := store.Sys().(*syscall.Stat_t)
			if !ok || uint64(owner.Dev) != rec.StoreDevice || owner.Ino != rec.StoreInode {
				return errors.New("store identity changed")
			}
		} else {
			sd, si, vd, vi, e := attachmentIdentity(root, c.VolumeID)
			if e != nil || sd != rec.StoreDevice || si != rec.StoreInode || vd != rec.VolumeDevice || vi != rec.VolumeInode {
				return errors.New("reserved volume identity changed")
			}
		}
		current, i, e := readAttachment(root, c.ReservationSHA256)
		if e != nil || current != rec || !regularinput.SameRevision(marker, i) {
			return errors.New("reservation changed")
		}
		return ctx.Err()
	}
	if e = checkIdentity(); e != nil {
		return r, e
	}
	if _, e = fingerprintLocked(ctx, root, c.Store, c.VolumeID, rec.ContentSHA256); e != nil {
		return r, e
	}
	if e = checkIdentity(); e != nil {
		return r, e
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return r, e
	}
	f, e := root.OpenFile(attachmentUseMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return r, e
	}
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = errors.New("incomplete use intent")
	}
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return r, e
	}
	if e = syncAttachmentParent(root); e != nil {
		return r, e
	}
	info, e := root.Lstat(attachmentUseMarker)
	if e != nil || !safePayload(info) || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return r, errors.New("unsafe use intent")
	}
	check := func() error {
		if e := checkIdentity(); e != nil {
			return e
		}
		now, e := root.Lstat(attachmentUseMarker)
		if e != nil || !regularinput.SameRevision(info, now) {
			return errors.New("use intent changed")
		}
		f, e := regularinput.Open(root, attachmentUseMarker, now)
		if e != nil {
			return e
		}
		b, err := io.ReadAll(io.LimitReader(f, int64(len(raw)+1)))
		after, se := f.Stat()
		ce := f.Close()
		if err != nil || se != nil || ce != nil || !bytes.Equal(b, raw) || !regularinput.SameRevision(info, after) {
			return errors.New("use intent not verified")
		}
		return ctx.Err()
	}
	if e = check(); e != nil {
		return r, e
	}
	if handoff != nil {
		if e = handoff(true); e != nil {
			return r, e
		}
		delegatedOwner = true
		if e = check(); e != nil {
			return r, e
		}
	}
	if e = execute(filepath.Join(c.Store, c.VolumeID), check); e != nil {
		return r, e
	}
	r.RuntimeCleanupVerified = true
	if handoff != nil {
		if e = check(); e != nil {
			return r, e
		}
		if e = handoff(false); e != nil {
			return r, e
		}
		delegatedOwner = false
	}

	if e = check(); e != nil {
		return r, e
	}
	verified, e := fingerprintLocked(ctx, root, c.Store, c.VolumeID, c.FinalSHA256)
	if e != nil {
		return r, errors.New("final content mismatch; preserve reservation and use evidence")
	}
	r.FinalSHA256 = verified.ContentSHA256
	payload, e := root.OpenRoot(c.VolumeID)
	if e != nil {
		return r, e
	}
	flushed, e := copyPayloadWithSync(ctx, payload, nil, true)
	closeErr := payload.Close()
	if e != nil || closeErr != nil || flushed.ContentSHA256 != c.FinalSHA256 {
		return r, errors.New("final volume durability not verified")
	}
	if _, e = fingerprintLocked(ctx, root, c.Store, c.VolumeID, c.FinalSHA256); e != nil {
		return r, e
	}
	if e = complete(r); e != nil {
		return r, e
	}

	if e = check(); e != nil {
		return r, e
	}
	// Remove the original reservation first: a crash leaves use evidence
	// that blocks all ordinary store operations, even without the reservation.
	if e = root.Remove(attachmentMarker); e != nil {
		return r, e
	}
	if e = syncAttachmentParent(root); e != nil {
		return r, e
	}
	if e = checkAttachmentStore(root, c.Store); e != nil {
		return r, e
	}
	now, e := root.Lstat(attachmentUseMarker)
	if e != nil || !regularinput.SameRevision(info, now) {
		return r, errors.New("use intent changed before release")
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
	if e = requireNoAttachmentUse(root); e != nil {
		return r, e
	}
	if e = checkAttachmentStore(root, c.Store); e != nil {
		return r, e
	}
	r.ReservationReleased = true
	r.RecoveryReviewRequired = false
	return r, nil
}
