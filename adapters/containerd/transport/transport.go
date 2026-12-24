// Package transport opens a guarded, local-only connection to a containerd
// socket. It refuses anything that is not a private Unix socket served by the
// expected user, and bounds how much the daemon may send back.
//
// These checks establish which local user is serving the socket. They are not
// GoreeCloud Identity authentication and grant no workload permissions.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	// MaxResponseBytes bounds a single decoded gRPC message before the
	// inventory adapter's own record limits apply.
	MaxResponseBytes = 8 << 20
	// MaxRequestBytes leaves room for the 1 MiB pieces containerd's client
	// sends when it stores an image.
	MaxRequestBytes = 4 << 20
	dialTimeout     = 3 * time.Second
	maxSocketPath   = 107 // sockaddr_un limit on Linux, excluding the NUL.
)

var (
	ErrPath  = errors.New("socket path must be absolute, clean and within the platform limit")
	ErrKind  = errors.New("path is not a Unix socket")
	ErrOwner = errors.New("socket or its directory is owned by an unexpected user")
	ErrMode  = errors.New("socket directory must be private to its owner and the socket not world-writable")
	ErrPeer  = errors.New("process serving the socket runs as an unexpected user")
)

// Check verifies the socket and its parent directory without connecting.
func Check(path string, uid uint32) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > maxSocketPath {
		return ErrPath
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("inspect socket directory: %w", err)
	}
	// A symlinked parent is refused rather than resolved.
	if !dir.IsDir() {
		return ErrPath
	}
	// containerd creates its socket with mode 0660, so the directory is the
	// boundary: nobody but its owner may even reach the socket.
	if err := owned(dir, uid, 0o077); err != nil {
		return err
	}
	sock, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect socket: %w", err)
	}
	if sock.Mode()&os.ModeSocket == 0 {
		return ErrKind
	}
	return owned(sock, uid, 0o002)
}

func owned(info os.FileInfo, uid uint32, forbidden os.FileMode) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid {
		return ErrOwner
	}
	if info.Mode().Perm()&forbidden != 0 {
		return ErrMode
	}
	return nil
}

// Dial checks path and returns a client whose every connection, including
// reconnects, is re-checked and confirmed with kernel peer credentials.
func Dial(path string, uid uint32) (*grpc.ClientConn, error) {
	if err := Check(path, uid); err != nil {
		return nil, err
	}
	return grpc.NewClient("passthrough:///goreecloud-local-engine",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(),
		grpc.WithDisableServiceConfig(),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return dialChecked(ctx, path, uid)
		}),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(MaxResponseBytes),
			grpc.MaxCallSendMsgSize(MaxRequestBytes)),
	)
}

func dialChecked(ctx context.Context, path string, uid uint32) (net.Conn, error) {
	if err := Check(path, uid); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	// The path can change between Check and connect, so the decision that
	// counts is the kernel's record of who is on the other end.
	if err := checkPeer(c, uid); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func checkPeer(c net.Conn, uid uint32) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ErrKind
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if cred.Uid != uid {
		return ErrPeer
	}
	return nil
}
