package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// An explicitly selected, side-by-side runtime, outside Docker's normal
// executable search paths. No user-controlled directory or digest is accepted.
const dedicatedRuntimePath = "/usr/local/libexec/goreecloud-containers/runc"
const dedicatedRuntimeSHA256 = "84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4"
const dedicatedRuntimeBytes = 8687184

func dedicatedRuntimeDirSafe(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && st.Uid == 0 && st.Gid == 0 && info.Mode().Perm()&0022 == 0
}

func trustedDedicatedRuntime(path string) error {
	if path != dedicatedRuntimePath {
		return errors.New("unexpected dedicated OCI runtime path")
	}
	// Inspect all directory components, not only the last two; refuse
	// aliases and user-writable parents. This is an owner-managed root trust
	// boundary, not protection against a privileged concurrent root writer.
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !dedicatedRuntimeDirSafe(info) {
			return errors.New("dedicated OCI runtime directory is unsafe")
		}
		if dir == "/" {
			break
		}
	}
	before, err := os.Lstat(path)
	if err != nil {
		return errors.New("dedicated OCI runtime unavailable")
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || st.Uid != 0 || st.Gid != 0 ||
		before.Mode().Perm() != 0755 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		st.Nlink != 1 || before.Size() != dedicatedRuntimeBytes {
		return errors.New("dedicated OCI runtime file metadata refused")
	}
	fd, err := os.Open(path)
	if err != nil {
		return errors.New("dedicated OCI runtime could not be opened")
	}
	defer fd.Close()
	opened, err := fd.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return errors.New("dedicated OCI runtime changed before verification")
	}
	if err := verifyRuntimeBytes(fd, dedicatedRuntimeBytes, dedicatedRuntimeSHA256); err != nil {
		return err
	}
	after, err := fd.Stat()
	if err != nil {
		return errors.New("dedicated OCI runtime metadata unavailable")
	}
	current, err := os.Lstat(path)
	if err != nil {
		return errors.New("dedicated OCI runtime path changed")
	}
	for _, info := range []os.FileInfo{opened, after, current} {
		if !os.SameFile(before, info) || info.Size() != before.Size() ||
			info.Mode() != before.Mode() || !info.ModTime().Equal(before.ModTime()) {
			return errors.New("dedicated OCI runtime changed during verification")
		}
		observed, ok := info.Sys().(*syscall.Stat_t)
		if !ok || observed.Uid != st.Uid || observed.Gid != st.Gid ||
			observed.Nlink != st.Nlink || observed.Ctim != st.Ctim {
			return errors.New("dedicated OCI runtime metadata changed during verification")
		}
	}
	return nil
}

func verifyRuntimeBytes(r io.Reader, size int64, expected string) error {
	if size <= 0 || size > 32<<20 {
		return errors.New("invalid dedicated OCI runtime size")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(r, size+1))
	if err != nil || n != size || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("dedicated OCI runtime digest or size mismatch")
	}
	return nil
}
