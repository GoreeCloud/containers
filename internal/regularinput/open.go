// Package regularinput admits only the regular file previously inspected.
// Nonblocking open avoids hanging on a substituted FIFO; no final symlink
// is admitted. This is not an immutable snapshot or a device sandbox.
package regularinput

import (
	"errors"
	"os"
	"syscall"
)

// SameRevision compares a Linux regular file's identity and metadata across
// observations. This detects ordinary in-place edits even if size and mtime
// were restored; it is not an immutable snapshot.
func SameRevision(a, b os.FileInfo) bool {
	if a == nil || b == nil || !a.Mode().IsRegular() || !b.Mode().IsRegular() || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctim == y.Ctim && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink
}

func Open(root *os.Root, name string, expected os.FileInfo) (*os.File, error) {
	if root == nil || expected == nil || !expected.Mode().IsRegular() {
		return nil, errors.New("regular input metadata required")
	}
	before, err := root.Lstat(name)
	if err != nil || !SameRevision(expected, before) {
		return nil, errors.New("regular input path changed before opening")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil || !SameRevision(expected, actual) {
		f.Close()
		return nil, errors.New("regular input changed during opening")
	}
	after, err := root.Lstat(name)
	if err != nil || !SameRevision(expected, after) {
		f.Close()
		return nil, errors.New("regular input path changed after opening")
	}
	return f, nil
}
