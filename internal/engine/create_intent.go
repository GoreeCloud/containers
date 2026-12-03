package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

// createIntent records what was known BEFORE a process was created. It is
// deliberately not a process identity or a claim of kernel absence.
type createIntent struct {
	Bundle                  string `json:"bundle"`
	BundleDevice            uint64 `json:"bundleDevice"`
	BundleInode             uint64 `json:"bundleInode"`
	ConfigDevice            uint64 `json:"configDevice"`
	ConfigInode             uint64 `json:"configInode"`
	ConfigChangeSeconds     int64  `json:"configChangeSeconds"`
	ConfigChangeNanoseconds int64  `json:"configChangeNanoseconds"`
	ConfigSHA256            string `json:"configSHA256"`
	StateDevice             uint64 `json:"stateDevice"`
	StateInode              uint64 `json:"stateInode"`
	BootSHA256              string `json:"bootSHA256"`
}

func validCreateIntent(v *createIntent) bool {
	return v != nil && filepath.IsAbs(v.Bundle) && filepath.Clean(v.Bundle) == v.Bundle && len(v.Bundle) <= 4096 && v.BundleInode > 0 && v.ConfigInode > 0 && v.StateInode > 0 && v.ConfigChangeSeconds > 0 && v.ConfigChangeNanoseconds >= 0 && v.ConfigChangeNanoseconds < 1000000000 && helperDigestPattern.MatchString(v.ConfigSHA256) && helperDigestPattern.MatchString(v.BootSHA256)
}
func captureCreateIntent(ctx context.Context, state, id, dir string, requireAbsent bool) (v createIntent, err error) {
	if ctx == nil || ctx.Err() != nil || ValidateID(id) != nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || len(dir) > 4096 {
		return v, errors.New("exact create context required")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return v, errors.New("exact bundle path required")
	}
	si, err := capturePrivateRuntimeRoot(state)
	if err != nil {
		return v, err
	}
	rt, err := journalRoot(state)
	if err != nil {
		return v, err
	}
	defer rt.Close()
	observed, err := rt.Lstat(".")
	if err != nil || !os.SameFile(si, observed) {
		return v, errors.New("state identity changed")
	}
	absent := func() error {
		if requireAbsent {
			if _, e := rt.Lstat(id); !os.IsNotExist(e) {
				return errors.New("create requires absent runtime metadata")
			}
		}
		return nil
	}
	if err = absent(); err != nil {
		return v, err
	}
	before, err := os.Lstat(dir)
	if err != nil || !before.IsDir() {
		return v, errors.New("bundle unavailable")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return v, err
	}
	defer root.Close()
	bi, err := root.Lstat(".")
	if err != nil || !os.SameFile(before, bi) {
		return v, errors.New("bundle identity changed")
	}
	i, err := root.Lstat("config.json")
	if err != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > 1<<20 {
		return v, errors.New("bounded regular config required")
	}
	f, err := regularinput.Open(root, "config.json", i)
	if err != nil {
		return v, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || int64(len(raw)) != i.Size() {
		return v, errors.New("config changed")
	}
	after, err := f.Stat()
	if err != nil || !regularinput.SameRevision(i, after) {
		return v, errors.New("config revision changed")
	}
	now, err := root.Lstat("config.json")
	if err != nil || !regularinput.SameRevision(i, now) {
		return v, errors.New("config path changed")
	}
	final, err := os.Lstat(dir)
	if err != nil || !os.SameFile(before, final) {
		return v, errors.New("bundle path changed")
	}
	real, err = filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return v, errors.New("bundle path changed")
	}
	st, ok := si.Sys().(*syscall.Stat_t)
	b, bok := bi.Sys().(*syscall.Stat_t)
	c, cok := i.Sys().(*syscall.Stat_t)
	if !ok || !bok || !cok || c.Nlink != 1 || c.Uid != uint32(os.Geteuid()) || i.Mode().Perm()&0022 != 0 {
		return v, errors.New("unsafe config identity")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(boot) == 0 || len(boot) > 128 {
		return v, errors.New("boot evidence unavailable")
	}
	v = createIntent{Bundle: dir, BundleDevice: uint64(b.Dev), BundleInode: b.Ino, ConfigDevice: uint64(c.Dev), ConfigInode: c.Ino, ConfigChangeSeconds: c.Ctim.Sec, ConfigChangeNanoseconds: c.Ctim.Nsec, ConfigSHA256: volumeDigest(raw), StateDevice: uint64(st.Dev), StateInode: st.Ino, BootSHA256: volumeDigest(boot)}
	if !validCreateIntent(&v) {
		return createIntent{}, errors.New("invalid create evidence")
	}
	if err = absent(); err != nil {
		return createIntent{}, err
	}
	final, err = capturePrivateRuntimeRoot(state)
	if err != nil || !os.SameFile(si, final) {
		return createIntent{}, errors.New("state path changed")
	}
	return v, ctx.Err()
}

type CreateIntentReview struct {
	ReadOnly                     bool `json:"readOnly"`
	PreDispatchRecorded          bool `json:"preDispatchRecorded"`
	OriginalCreateIntentVerified bool `json:"originalCreateIntentVerified"`
	RuntimeMetadataPresent       bool `json:"runtimeMetadataPresent"`
	OriginalProcessAbsent        bool `json:"originalProcessAbsent"`
	CgroupAbsenceVerified        bool `json:"cgroupAbsenceVerified"`
	RecoveryRequired             bool `json:"recoveryRequired"`
	RecoveryAuthorized           bool `json:"recoveryAuthorized"`
}

func (e *Engine) ReviewCreateIntent(ctx context.Context, id, pin string) (r CreateIntentReview, err error) {
	r = CreateIntentReview{ReadOnly: true, RecoveryRequired: true}
	if ctx == nil || !helperDigestPattern.MatchString(pin) {
		return r, errors.New("independent create journal pin required")
	}
	err = WithContainerLock(ctx, e.StateRoot, id, func() error {
		root, err := journalRoot(e.StateRoot)
		if err != nil {
			return err
		}
		defer root.Close()
		before, err := root.Lstat(".")
		if err != nil {
			return err
		}
		j, err := root.Lstat("journal")
		if err != nil {
			return err
		}
		name := "journal/" + id + ".pending"
		marker, err := root.Lstat(name)
		if err != nil {
			return err
		}
		var rec journalRecord
		if err = pinnedVolumeEvidence(root, name, pin, &rec); err != nil {
			return err
		}
		if !validJournalRecord(rec, id) || (rec.Version != 3 && rec.Version != 5) {
			return errors.New("original create intent required; legacy journal remains unresolved")
		}
		var previous os.FileInfo
		for n := 0; n < 2; n++ {
			v, err := captureCreateIntent(ctx, e.StateRoot, id, rec.Create.Bundle, false)
			if err != nil || v != *rec.Create {
				return errors.New("original create intent identity not verified")
			}
			i, err := root.Lstat(id)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if i != nil && privateStateInfo(i) != nil {
				return errors.New("unsafe runtime metadata")
			}
			if n == 0 {
				previous = i
			} else if !equalInventoryInfo(previous, i) {
				return errors.New("runtime metadata changed")
			}
			if err = verifyRecoveryMarker(root, name, marker); err != nil {
				return err
			}
			if err = verifyRuntimeDirectories(root, e.StateRoot, before, "journal", j); err != nil {
				return err
			}
			var again journalRecord
			if err = pinnedVolumeEvidence(root, name, pin, &again); err != nil || !validJournalRecord(again, id) || again.Version != rec.Version || *again.Create != v {
				return errors.New("create journal changed")
			}
		}
		r.OriginalCreateIntentVerified = true
		r.PreDispatchRecorded = rec.Version == 5
		r.RuntimeMetadataPresent = previous != nil
		return ctx.Err()
	})
	return r, err
}
