package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const cgroup2Magic = 0x63677270

type stopCgroupIntent struct {
	Path         string `json:"path"`
	ParentDevice uint64 `json:"parentDevice"`
	ParentInode  uint64 `json:"parentInode"`
	Device       uint64 `json:"device"`
	Inode        uint64 `json:"inode"`
}

func validStopCgroup(v *stopCgroupIntent, id string) bool {
	if v == nil || len(v.Path) > 4096 || v.ParentInode == 0 || v.Inode == 0 || v.ParentDevice != v.Device {
		return false
	}
	p, e := resourceCgroupPath("0::/"+v.Path, id)
	return e == nil && p == v.Path
}
func kernelCgroupRoot() (*os.Root, error) {
	var fs syscall.Statfs_t
	if e := syscall.Statfs("/sys/fs/cgroup", &fs); e != nil || fs.Type != cgroup2Magic {
		return nil, errors.New("unified kernel cgroup filesystem required")
	}
	return os.OpenRoot("/sys/fs/cgroup")
}
func captureGroupIdentity(root *os.Root, path, id string) (v stopCgroupIntent, err error) {
	p, e := resourceCgroupPath("0::/"+path, id)
	if e != nil || p != path {
		return v, errors.New("exact private guest cgroup path required")
	}
	parent, e := root.Lstat(filepath.Dir(path))
	if e != nil || !parent.IsDir() {
		return v, errors.New("cgroup parent unavailable")
	}
	leaf, e := root.Lstat(path)
	if e != nil || !leaf.IsDir() {
		return v, errors.New("cgroup leaf unavailable")
	}
	a, ok := parent.Sys().(*syscall.Stat_t)
	b, ok2 := leaf.Sys().(*syscall.Stat_t)
	if !ok || !ok2 {
		return v, errors.New("cgroup identity unavailable")
	}
	v = stopCgroupIntent{Path: path, ParentDevice: uint64(a.Dev), ParentInode: a.Ino, Device: uint64(b.Dev), Inode: b.Ino}
	if !validStopCgroup(&v, id) {
		return stopCgroupIntent{}, errors.New("invalid cgroup identity")
	}
	return v, nil
}

// Capture only a scoped guest's existing kernel membership; never select an
// arbitrary cgroup supplied by a command-line argument.
func captureStopCgroup(ctx context.Context, b InstanceBinding) (v stopCgroupIntent, err error) {
	if ctx == nil || ctx.Err() != nil || b.ProcessPID < 2 {
		return v, errors.New("original running process required")
	}
	if err = verifyStagingScope(ctx, nil); err != nil {
		return v, err
	}
	self, err := os.OpenRoot("/proc/self")
	if err != nil {
		return v, err
	}
	defer self.Close()
	m, err := boundedKernelRead(self, "cgroup")
	if err != nil {
		return v, err
	}
	scope, err := stagingParent(m)
	if err != nil {
		return v, err
	}
	proc, err := os.OpenRoot("/proc/" + strconv.FormatInt(b.ProcessPID, 10))
	if err != nil {
		return v, err
	}
	defer proc.Close()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || volumeDigest(boot) != b.BootSHA256 {
		return v, errors.New("original boot required")
	}
	checkGeneration := func() error {
		raw, e := boundedKernelRead(proc, "stat")
		if e != nil {
			return e
		}
		g, e := procGeneration(raw, b.ProcessPID)
		if e != nil {
			return e
		}
		if volumeDigest([]byte(fmt.Sprintf("goreecloud-process-v1\x00%s\x00%d\x00%s", strings.TrimSpace(string(boot)), b.ProcessPID, g))) != b.ProcessSHA256 {
			return errors.New("original generation changed")
		}
		return ctx.Err()
	}
	if err = checkGeneration(); err != nil {
		return v, err
	}
	membership, err := boundedKernelRead(proc, "cgroup")
	if err != nil {
		return v, err
	}
	path, err := stagingGuestPath(membership, b.ID, scope)
	if err != nil {
		return v, err
	}
	root, err := kernelCgroupRoot()
	if err != nil {
		return v, err
	}
	defer root.Close()
	v, err = captureGroupIdentity(root, path, b.ID)
	if err != nil {
		return v, err
	}
	group, err := root.OpenRoot(path)
	if err != nil {
		return v, err
	}
	defer group.Close()
	info, err := group.Stat(".")
	if err != nil || !sameCgroupInfo(info, v.Device, v.Inode) {
		return v, errors.New("cgroup descriptor mismatch")
	}
	typ, err := boundedKernelRead(group, "cgroup.type")
	if err != nil || strings.TrimSpace(typ) != "domain" {
		return v, errors.New("domain cgroup required")
	}
	members, err := boundedKernelRead(group, "cgroup.procs")
	if err != nil {
		return v, err
	}
	found := false
	for _, pid := range strings.Fields(members) {
		if pid == strconv.FormatInt(b.ProcessPID, 10) {
			found = true
		}
	}
	if !found {
		return v, errors.New("original process not in recorded cgroup")
	}
	again, err := boundedKernelRead(proc, "cgroup")
	if err != nil || again != membership {
		return v, errors.New("process cgroup changed")
	}
	if err = checkGeneration(); err != nil {
		return v, err
	}
	other, err := captureGroupIdentity(root, path, b.ID)
	if err != nil || other != v {
		return v, errors.New("cgroup identity changed")
	}
	return v, ctx.Err()
}
func sameCgroupInfo(i os.FileInfo, dev, ino uint64) bool {
	if i == nil || !i.IsDir() {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && uint64(s.Dev) == dev && s.Ino == ino
}

// populated=0 is recursive for cgroup v2, unlike cgroup.procs. Reject
// malformed and duplicate fields; do not accept an inaccessible group.
func emptyGroupEvents(raw string) bool {
	seen := map[string]bool{}
	value := ""
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || seen[f[0]] {
			return false
		}
		// cgroup.events is a flat-keyed kernel interface. Accept future
		// counters only when their key and unsigned decimal value are valid.
		for i, c := range f[0] {
			if !(c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '_')) {
				return false
			}
		}
		for _, c := range f[1] {
			if c < '0' || c > '9' {
				return false
			}
		}
		if _, err := strconv.ParseUint(f[1], 10, 64); err != nil {
			return false
		}
		if (f[0] == "populated" || f[0] == "frozen") && f[1] != "0" && f[1] != "1" {
			return false
		}
		seen[f[0]] = true
		if f[0] == "populated" {
			value = f[1]
		}
	}
	return value == "0"
}

type groupObservation int

const (
	groupUnknown groupObservation = iota
	groupEmpty
	groupPathAbsent
)

func reviewStopGroup(root *os.Root, id string, v stopCgroupIntent) (groupObservation, error) {
	if !validStopCgroup(&v, id) {
		return groupUnknown, errors.New("original cgroup evidence required")
	}
	parentPath := filepath.Dir(v.Path)
	checkParent := func() error {
		i, e := root.Lstat(parentPath)
		if e != nil || !sameCgroupInfo(i, v.ParentDevice, v.ParentInode) {
			return errors.New("original cgroup parent unavailable or replaced")
		}
		return nil
	}
	if e := checkParent(); e != nil {
		return groupUnknown, e
	}
	parent, e := root.OpenRoot(parentPath)
	if e != nil {
		return groupUnknown, e
	}
	defer parent.Close()
	i, e := parent.Stat(".")
	if e != nil || !sameCgroupInfo(i, v.ParentDevice, v.ParentInode) {
		return groupUnknown, errors.New("parent descriptor mismatch")
	}
	leaf := filepath.Base(v.Path)
	var result groupObservation
	for n := 0; n < 2; n++ {
		info, e := parent.Lstat(leaf)
		var observed groupObservation
		if os.IsNotExist(e) {
			observed = groupPathAbsent
		} else {
			if e != nil || !sameCgroupInfo(info, v.Device, v.Inode) {
				return groupUnknown, errors.New("recorded cgroup changed")
			}
			g, e := parent.OpenRoot(leaf)
			if e != nil {
				return groupUnknown, e
			}
			actual, e := g.Stat(".")
			if e != nil || !sameCgroupInfo(actual, v.Device, v.Inode) {
				g.Close()
				return groupUnknown, errors.New("cgroup descriptor changed")
			}
			typ, te := boundedKernelRead(g, "cgroup.type")
			events, ee := boundedKernelRead(g, "cgroup.events")
			members, me := boundedKernelRead(g, "cgroup.procs")
			g.Close()
			if te != nil || ee != nil || me != nil || strings.TrimSpace(typ) != "domain" || !emptyGroupEvents(events) || strings.TrimSpace(members) != "" {
				return groupUnknown, errors.New("original cgroup subtree not verified empty")
			}
			after, e := parent.Lstat(leaf)
			if e != nil || !sameCgroupInfo(after, v.Device, v.Inode) {
				return groupUnknown, errors.New("cgroup changed during observation")
			}
			observed = groupEmpty
		}
		if n == 0 {
			result = observed
		} else if result != observed {
			return groupUnknown, errors.New("cgroup observation changed")
		}
		if e = checkParent(); e != nil {
			return groupUnknown, e
		}
	}
	return result, nil
}
