package internet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What Linux expects; see landlock(7).
type ruleset struct {
	files, network, scoped uint64
}

type folderRule struct {
	allowed uint64
	folder  int32
	_       int32
}

// lockDown gives up everything that carrying traffic does not need: files,
// starting programs, gaining rights, and signals to other programs. Only the
// folder with the list of name servers stays readable. It reports whether
// this kernel can keep files out of reach.
func lockDown() (bool, error) {
	if err := everyThread(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); err != nil {
		return false, fmt.Errorf("give up rights: %w", err)
	}
	version, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return false, nil
	}
	// What each version of this feature can forbid.
	rights := uint64(1)<<13 - 1
	if version >= 2 {
		rights |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if version >= 3 {
		rights |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if version >= 5 {
		rights |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	attr := ruleset{files: rights}
	if version >= 6 {
		attr.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	set, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return false, fmt.Errorf("keep files out of reach: %w", errno)
	}
	defer unix.Close(int(set))
	// The list is replaced as a whole when it changes, so the folder counts.
	if list, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil {
		dir, err := unix.Open(filepath.Dir(list), unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return false, err
		}
		defer unix.Close(dir)
		rule := folderRule{allowed: unix.LANDLOCK_ACCESS_FS_READ_FILE, folder: int32(dir)}
		if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, set, 1 /* a folder */, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
			return false, fmt.Errorf("keep files out of reach: %w", errno)
		}
	}
	if err := everyThread(unix.SYS_LANDLOCK_RESTRICT_SELF, set, 0, 0); err != nil {
		return false, fmt.Errorf("keep files out of reach: %w", err)
	}
	// Trust it only once it is seen to work.
	if f, err := os.Open("/proc/self/status"); err == nil {
		f.Close()
		return false, errors.New("files are still within reach")
	}
	return true, nil
}

// everyThread is needed because Linux keeps these settings for each thread.
func everyThread(call, a, b, c uintptr) error {
	if _, _, errno := syscall.AllThreadsSyscall(call, a, b, c); errno != 0 {
		return errno
	}
	return nil
}
