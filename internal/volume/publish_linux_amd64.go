//go:build linux && amd64

package volume

import (
	"os"
	"syscall"
	"unsafe"
)

// Linux x86-64 __NR_renameat2=316 and RENAME_NOREPLACE=1. Do not
// substitute an ordinary rename on an unsupported kernel/filesystem.
func renameNoReplace(dir *os.File, from, to string) error {
	a, e := syscall.BytePtrFromString(from)
	if e != nil {
		return e
	}
	b, e := syscall.BytePtrFromString(to)
	if e != nil {
		return e
	}
	_, _, errno := syscall.Syscall6(316, dir.Fd(), uintptr(unsafe.Pointer(a)), dir.Fd(), uintptr(unsafe.Pointer(b)), 1, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
