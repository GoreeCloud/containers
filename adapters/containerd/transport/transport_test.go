package transport

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	version "github.com/containerd/containerd/api/services/version/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func me() uint32 { return uint32(os.Geteuid()) }

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "gct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func listen(t *testing.T, path string) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestCheckRejects(t *testing.T) {
	dir := privateDir(t)
	good := filepath.Join(dir, "s.sock")
	listen(t, good)
	for _, mode := range []os.FileMode{0o600, 0o660} { // 0660 is containerd's own default
		if err := os.Chmod(good, mode); err != nil {
			t.Fatal(err)
		}
		if err := Check(good, me()); err != nil {
			t.Fatalf("private socket with mode %o refused: %v", mode, err)
		}
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sockLink := filepath.Join(dir, "link.sock")
	if err := os.Symlink(good, sockLink); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(privateDir(t), "d")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open.sock")
	listen(t, open)
	if err := os.Chmod(open, 0o666); err != nil {
		t.Fatal(err)
	}
	inDir := func(mode os.FileMode) string {
		d := privateDir(t)
		s := filepath.Join(d, "s.sock")
		listen(t, s)
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return s
	}

	for _, c := range []struct {
		name, path string
		uid        uint32
		want       error
	}{
		{"relative", "s.sock", me(), ErrPath},
		{"unclean", dir + "/../" + filepath.Base(dir) + "/s.sock", me(), ErrPath},
		{"too long", "/" + strings.Repeat("a", maxSocketPath), me(), ErrPath},
		{"missing", filepath.Join(dir, "none"), me(), os.ErrNotExist},
		{"regular file", file, me(), ErrKind},
		{"symlinked socket", sockLink, me(), ErrKind},
		{"symlinked directory", filepath.Join(dirLink, "s.sock"), me(), ErrPath},
		{"other owner", good, me() + 1, ErrOwner},
		{"writable socket", open, me(), ErrMode},
		{"group-reachable directory", inDir(0o710), me(), ErrMode},
		{"world-reachable directory", inDir(0o711), me(), ErrMode},
		{"writable directory", inDir(0o777), me(), ErrMode},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := Check(c.path, c.uid); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if _, err := Dial(c.path, c.uid); !errors.Is(err, c.want) {
				t.Fatalf("Dial got %v, want %v", err, c.want)
			}
		})
	}
}

func TestPeerMismatchCloses(t *testing.T) {
	path := filepath.Join(privateDir(t), "s.sock")
	l := listen(t, path)
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := checkPeer(c, me()); err != nil {
		t.Fatalf("own peer refused: %v", err)
	}
	if err := checkPeer(c, me()+1); !errors.Is(err, ErrPeer) {
		t.Fatalf("got %v, want ErrPeer", err)
	}
}

type versionServer struct {
	version.UnimplementedVersionServer
	reply string
}

func (s versionServer) Version(context.Context, *emptypb.Empty) (*version.VersionResponse, error) {
	return &version.VersionResponse{Version: s.reply}, nil
}

func serve(t *testing.T, path, reply string) *grpc.Server {
	t.Helper()
	s := grpc.NewServer(grpc.MaxSendMsgSize(64 << 20))
	version.RegisterVersionServer(s, versionServer{reply: reply})
	l := listen(t, path)
	go s.Serve(l)
	t.Cleanup(s.Stop)
	return s
}

func TestRoundTripAndResponseBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := privateDir(t)

	small := filepath.Join(dir, "a.sock")
	serve(t, small, "v2")
	c, err := Dial(small, me())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := version.NewVersionClient(c).Version(ctx, &emptypb.Empty{})
	if err != nil || r.Version != "v2" {
		t.Fatalf("got %v, %v", r, err)
	}

	large := filepath.Join(dir, "b.sock")
	serve(t, large, strings.Repeat("x", MaxResponseBytes+1))
	b, err := Dial(large, me())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := version.NewVersionClient(b).Version(ctx, &emptypb.Empty{}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized reply: got %v, want ResourceExhausted", err)
	}
}

// A socket that becomes unsafe after the first call must not be reused on
// reconnect.
func TestReconnectIsRechecked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := filepath.Join(privateDir(t), "s.sock")
	first := serve(t, path, "one")
	c, err := Dial(path, me())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v := version.NewVersionClient(c)
	if _, err := v.Version(ctx, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	first.Stop()
	os.Remove(path)
	serve(t, path, "two")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		c.ResetConnectBackoff()
		if r, err := v.Version(ctx, &emptypb.Empty{}); err == nil {
			t.Fatalf("reused unsafe socket, reply %q", r.Version)
		}
	}
}
