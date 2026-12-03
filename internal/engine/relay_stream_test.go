package engine

import (
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func relaySocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	f, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	out := []*net.UnixConn{}
	for _, n := range f {
		file := os.NewFile(uintptr(n), "relay-test")
		c, e := net.FileConn(file)
		file.Close()
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, c.(*net.UnixConn))
	}
	return out[0], out[1]
}
func TestRelayStreamOpaqueHalfClose(t *testing.T) {
	for _, payload := range []string{"\x00request\xff", strings.Repeat("a", 64), strings.Repeat("x", 65)} {
		t.Run("length-"+strconv.Itoa(len(payload)), func(t *testing.T) {
			a, client := relaySocketPair(t)
			target, b := relaySocketPair(t)
			defer a.Close()
			defer b.Close()
			deadline := time.Now().Add(2 * time.Second)
			a.SetDeadline(deadline)
			b.SetDeadline(deadline)
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			type outcome struct {
				r RelayStreamResult
				e error
			}
			done := make(chan outcome, 1)
			go func() { r, e := bridgeRelayStreams(ctx, client, target, 64, deadline); done <- outcome{r, e} }()
			_, _ = io.WriteString(a, payload)
			_ = a.CloseWrite()
			received, e := io.ReadAll(b)
			if len(payload) > 64 {
				if len(received) > 64 {
					t.Fatal("over-budget byte forwarded")
				}
				if r := <-done; r.e == nil {
					t.Fatal("over-budget stream accepted")
				}
				return
			}
			if e != nil || string(received) != payload {
				t.Fatal(received, e)
			}
			response := "\x00response\xfe"
			if _, e = io.WriteString(b, response); e != nil {
				t.Fatal(e)
			}
			if e = b.CloseWrite(); e != nil {
				t.Fatal(e)
			}
			got, e := io.ReadAll(a)
			if e != nil || string(got) != response {
				t.Fatal(got, e)
			}
			r := <-done
			if r.e != nil || r.r.ToTarget != int64(len(payload)) || r.r.ToClient != int64(len(response)) {
				t.Fatal(r)
			}
		})
	}
}
func TestRelayStreamCancellation(t *testing.T) {
	a, client := relaySocketPair(t)
	target, b := relaySocketPair(t)
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := bridgeRelayStreams(ctx, client, target, 64, time.Now().Add(time.Second)); e == nil {
		t.Fatal("cancelled stream accepted")
	}
}
