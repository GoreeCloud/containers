package ociimage

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// acquireGraphAdmission uses the already anchored directory inode as a
// cooperative lock. All graph staging modes sharing that parent serialize
// across processes. Different parent inodes, older staging APIs, other
// engines and noncooperating writers are outside the scope. The caller
// must keep the parent under owner control and verify its external path.
func acquireGraphAdmission(ctx context.Context, root *os.Root, expected os.FileInfo) (*os.File, error) {
	if ctx == nil {
		return nil, errors.New("graph admission context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if privateStoreInfo(expected) != nil {
		return nil, errors.New("private graph admission parent required")
	}
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) {
		f.Close()
		return nil, err
	}
	check := func() error {
		actual, err := f.Stat()
		if err != nil || privateStoreInfo(actual) != nil || !os.SameFile(expected, actual) {
			return errors.New("graph admission directory identity changed")
		}
		anchored, err := root.Lstat(".")
		if err != nil || privateStoreInfo(anchored) != nil || !os.SameFile(actual, anchored) {
			return errors.New("graph admission anchor changed")
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return fail(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fail(errors.New("graph staging parent busy; retry after active operation"))
		}
		return fail(errors.New("graph staging parent lock unavailable"))
	}
	if err := check(); err != nil {
		return fail(err)
	}
	// Closing this descriptor releases the lock, including at process exit.
	// Never unlink the directory or create/remove a separate lock artifact.
	return f, nil
}
