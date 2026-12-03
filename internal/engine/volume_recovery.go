package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/bundle"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"github.com/GoreeCloud/containers/internal/volume"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type volumeUseDescriptor struct {
	ID, State, Bundle, SnapshotSHA256, ConfigSHA256, BootSHA256, ReservationSHA256, FinalSHA256 string
	StateDevice, StateInode                                                                     uint64
	OwnershipHelperSHA256                                                                       string `json:",omitempty"`
}
type volumeRuntimeCleanup struct {
	UseSHA256 string
	Binding   InstanceBinding
}

func pinnedVolumeEvidence(root *os.Root, name, pin string, out any) error {
	i, e := root.Lstat(name)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() < 1 || i.Size() > 8192 {
		return errors.New("private recovery evidence required")
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("unsafe recovery evidence")
	}
	f, e := regularinput.Open(root, name, i)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	after, ae := f.Stat()
	now, ne := root.Lstat(name)
	if e != nil || ae != nil || ne != nil || int64(len(b)) != i.Size() || volumeDigest(b) != pin || !regularinput.SameRevision(i, after) || !regularinput.SameRevision(i, now) {
		return errors.New("recovery evidence pin mismatch")
	}
	if json.Unmarshal(b, out) != nil {
		return errors.New("invalid evidence")
	}
	canonical, e := json.Marshal(out)
	if e != nil || !bytes.Equal(canonical, b) {
		return errors.New("noncanonical recovery evidence")
	}
	return nil
}

// RecoverVolumeExercise never signals or adopts a guest. Only an already
// cleaned-up, same-boot finite exercise with exact durable evidence qualifies.
func RecoverVolumeExercise(ctx context.Context, store, run, usePin, cleanupPin, finalPin, binary string) (volume.UseRecoveryReport, error) {
	empty := volume.UseRecoveryReport{UseReport: volume.UseReport{RecoveryReviewRequired: true}}
	if ctx == nil || os.Geteuid() == 0 || filepath.Base(binary) != "runc" || !helperDigestPattern.MatchString(cleanupPin) {
		return empty, errors.New("exact cleanup pin and nonroot runtime required")
	}
	for _, p := range []string{store, run} {
		real, e := filepath.EvalSymlinks(p)
		if e != nil || real != p || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return empty, errors.New("clean private paths required")
		}
	}
	if e := privateDir(run); e != nil {
		return empty, e
	}
	root, e := os.OpenRoot(run)
	if e != nil {
		return empty, e
	}
	defer root.Close()
	runInfo, e := root.Stat(".")
	if e != nil {
		return empty, e
	}
	verify := func(c volume.UseContract) error {
		current, e := os.Lstat(run)
		if e != nil || !os.SameFile(runInfo, current) || privateStateInfo(current) != nil {
			return errors.New("run identity changed")
		}
		var d volumeUseDescriptor
		if e = pinnedVolumeEvidence(root, "use.json", c.UseSHA256, &d); e != nil {
			return e
		}
		if d.OwnershipHelperSHA256 != "" {
			return errors.New("delegated fixture requires separate ownership recovery review")
		}
		var cleaned volumeRuntimeCleanup
		if e = pinnedVolumeEvidence(root, "runtime-cleanup.json", cleanupPin, &cleaned); e != nil {
			return e
		}
		var binding InstanceBinding
		b, e := json.Marshal(cleaned.Binding)
		if e != nil {
			return e
		}
		if e = pinnedVolumeEvidence(root, "binding.json", volumeDigest(b), &binding); e != nil {
			return e
		}
		if cleaned.UseSHA256 != c.UseSHA256 || binding != cleaned.Binding || binding.ID != d.ID || binding.Bundle != d.Bundle || binding.BootSHA256 != d.BootSHA256 || d.ReservationSHA256 != c.ReservationSHA256 || d.FinalSHA256 != c.FinalSHA256 || d.State != filepath.Join(run, "runtime", "goreecloud-containers") || filepath.Dir(d.Bundle) != run || !strings.HasPrefix(filepath.Base(d.Bundle), "bundle-") || d.ID != "gc-vol-"+strings.TrimPrefix(volumeDigest([]byte(run)), "sha256:")[:32] {
			return errors.New("cleanup contract mismatch")
		}
		boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if e != nil || len(boot) > 128 || volumeDigest(boot) != d.BootSHA256 {
			return errors.New("original boot required")
		}
		stateCheck := func() error {
			real, e := filepath.EvalSymlinks(d.State)
			if e != nil || real != d.State {
				return errors.New("state path changed")
			}
			i, e := os.Lstat(d.State)
			if e != nil || privateStateInfo(i) != nil {
				return errors.New("private state required")
			}
			st, ok := i.Sys().(*syscall.Stat_t)
			if !ok || uint64(st.Dev) != d.StateDevice || st.Ino != d.StateInode {
				return errors.New("state identity changed")
			}
			return ctx.Err()
		}
		if e = stateCheck(); e != nil {
			return e
		}
		mount := bundle.Mount{Destination: c.Target, Type: "bind", Source: filepath.Join(store, c.VolumeID), Options: []string{"bind", "nosuid", "nodev", "noexec", c.Mode}}
		s, e := bundle.LoadReservedVolume(d.Bundle, mount, d.ConfigSHA256)
		if e != nil {
			return e
		}
		// Revalidate the exact no-process-creation profile used to authorize the
		// original guest; remove only the in-memory expected mount before review.
		var base []bundle.Mount
		for _, m := range s.Mounts {
			if m.Type != "bind" {
				base = append(base, m)
			}
		}
		s.Mounts = base
		if e = checkVolumeProfile(s); e != nil {
			return e
		}
		rt, e := New(binary, d.State, nil)
		if e != nil {
			return e
		}
		if e = rt.CheckAbsentBinding(ctx, binding); e != nil {
			return e
		}
		inv, e := rt.Inventory(ctx)
		if e != nil || inv.RecoveryRequired || len(inv.Entries) != 0 {
			return errors.New("runtime not empty")
		}
		return stateCheck()
	}
	r, e := volume.RecoverCompletedUse(ctx, store, run, usePin, finalPin, verify, func(c volume.UseContract, v volume.UseRecoveryReport) error {
		return volumeEvidence(root, "recovery-approved.json", struct {
			Contract      volume.UseContract
			CleanupSHA256 string
			Evidence      volume.UseRecoveryReport
		}{c, cleanupPin, v})
	})
	if e != nil {
		return r, e
	}
	if e = volumeEvidence(root, "recovery-result.json", r); e != nil {
		r.RecoveryReviewRequired = true
		return r, e
	}
	return r, nil
}
