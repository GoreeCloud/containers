// Package volume manages caller-owned persistent storage directories, not mounts.
package volume

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const MaxVolumes = 1024

var validID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

type Report struct {
	ID      string `json:"id"`
	Exists  bool   `json:"exists"`
	Private bool   `json:"private"`
	Mounted bool   `json:"mountVerified"`
}

func privateDir(info os.FileInfo) bool {
	if info == nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}
func open(parent string) (*os.Root, error) {
	if os.Geteuid() == 0 || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, errors.New("nonroot clean absolute private volume store required")
	}
	for _, component := range strings.Split(parent, string(os.PathSeparator)) {
		if strings.HasPrefix(component, ".gc-copy-") {
			return nil, errors.New("unfinished volume staging tree requires review")
		}
	}
	real, e := filepath.EvalSymlinks(parent)
	if e != nil || real != parent {
		return nil, errors.New("symlinked volume store")
	}
	before, e := os.Lstat(parent)
	if e != nil || !privateDir(before) {
		return nil, errors.New("volume store must be caller-owned mode 0700")
	}
	r, e := os.OpenRoot(parent)
	if e != nil {
		return nil, e
	}
	after, e := r.Stat(".")
	if e != nil || !os.SameFile(before, after) {
		r.Close()
		return nil, errors.New("volume store changed")
	}
	return r, nil
}

// Create refuses existing names. Never removes or resets existing data.
func Create(ctx context.Context, parent, id string) (Report, error) {
	if ctx == nil || !validID.MatchString(id) {
		return Report{}, errors.New("invalid volume ID or context")
	}
	if e := ctx.Err(); e != nil {
		return Report{}, e
	}
	r, e := open(parent)
	if e != nil {
		return Report{}, e
	}
	defer r.Close()
	guard, e := lockStore(ctx, r, syscall.LOCK_EX)
	if e != nil {
		return Report{}, e
	}
	defer guard.Close()
	n, e := countLocked(ctx, r)
	if e != nil {
		return Report{}, e
	}
	if n >= MaxVolumes {
		return Report{}, errors.New("volume count capacity reached")
	}
	if e = ctx.Err(); e != nil {
		return Report{}, e
	}
	if e = r.Mkdir(id, 0700); e != nil {
		return Report{}, e
	}
	info, e := r.Lstat(id)
	if e != nil || !privateDir(info) {
		return Report{}, errors.New("created volume requires inspection")
	}
	dir, e := r.Open(".")
	if e != nil {
		return Report{}, e
	}
	e = errors.Join(dir.Sync(), dir.Close())
	if e != nil {
		return Report{}, errors.New("volume creation durability uncertain; inspect existing data")
	}
	return Report{ID: id, Exists: true, Private: true}, nil
}
func Inspect(ctx context.Context, parent, id string) (Report, error) {
	if ctx == nil || !validID.MatchString(id) {
		return Report{}, errors.New("invalid volume ID or context")
	}
	if e := ctx.Err(); e != nil {
		return Report{}, e
	}
	r, e := open(parent)
	if e != nil {
		return Report{}, e
	}
	defer r.Close()
	guard, e := lockStore(ctx, r, syscall.LOCK_SH)
	if e != nil {
		return Report{}, e
	}
	defer guard.Close()
	info, e := r.Lstat(id)
	if os.IsNotExist(e) {
		return Report{ID: id}, nil
	}
	if e != nil || !privateDir(info) {
		return Report{}, errors.New("unsafe volume directory")
	}
	return Report{ID: id, Exists: true, Private: true}, nil
}

// Count is deliberately aggregate-only and does not read private payloads.
func Count(ctx context.Context, parent string) (int, error) {
	if ctx == nil {
		return 0, errors.New("context required")
	}
	r, e := open(parent)
	if e != nil {
		return 0, e
	}
	defer r.Close()
	guard, e := lockStore(ctx, r, syscall.LOCK_SH)
	if e != nil {
		return 0, e
	}
	defer guard.Close()
	return countLocked(ctx, r)
}
func countLocked(ctx context.Context, r *os.Root) (int, error) {
	f, e := r.Open(".")
	if e != nil {
		return 0, e
	}
	defer f.Close()
	names, e := f.Readdirnames(MaxVolumes + 1)
	if e != nil && e != io.EOF {
		return 0, e
	}
	if len(names) > MaxVolumes {
		return 0, errors.New("volume inventory exceeds bound")
	}
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return 0, e
		}
		info, e := r.Lstat(name)
		if e != nil || !validID.MatchString(name) || !privateDir(info) {
			return 0, errors.New("unrecognized or unsafe volume entry")
		}
	}
	return len(names), nil
}

// Lock the actual anchored store directory rather than introducing a lock
// filename into volume inventory. Cooperating processes share this bound;
// uncooperative direct filesystem writers remain outside the guarantee.
func lockStore(ctx context.Context, r *os.Root, mode int) (*os.File, error) {
	f, e := r.Open(".")
	if e != nil {
		return nil, e
	}
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
		if e == nil {
			if e = ctx.Err(); e != nil {
				f.Close()
				return nil, e
			}
			return f, nil
		}
		if e != syscall.EWOULDBLOCK && e != syscall.EAGAIN && e != syscall.EINTR {
			f.Close()
			return nil, e
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// lockCopyParents acquires a shared source and exclusive destination lock in
// ascending anchored (device,inode) order, regardless of request direction.
// Refuse aliased roots before flock; no path-based lock ordering.
func lockCopyParents(ctx context.Context, source, destination *os.Root) (func(), error) {
	if ctx == nil || source == nil || destination == nil {
		return nil, errors.New("two private roots required")
	}
	a, e := source.Stat(".")
	if e != nil {
		return nil, e
	}
	b, e := destination.Stat(".")
	if e != nil {
		return nil, e
	}
	if !privateDir(a) || !privateDir(b) || os.SameFile(a, b) {
		return nil, errors.New("distinct private copy roots required")
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	if !ok || !ok2 {
		return nil, errors.New("copy root identity unavailable")
	}
	first, second := source, destination
	firstMode, secondMode := syscall.LOCK_SH, syscall.LOCK_EX
	if x.Dev > y.Dev || (x.Dev == y.Dev && x.Ino > y.Ino) {
		first, second = second, first
		firstMode, secondMode = secondMode, firstMode
	}
	one, e := lockStore(ctx, first, firstMode)
	if e != nil {
		return nil, e
	}
	two, e := lockStore(ctx, second, secondMode)
	if e != nil {
		one.Close()
		return nil, e
	}
	return func() { two.Close(); one.Close() }, nil
}
