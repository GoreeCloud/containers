package forward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/containers/network"
)

var here = netip.MustParseAddr("127.0.0.1")

var at = func() network.Address {
	reach = func(network.Address) netip.Addr { return here }
	a, err := network.Parse("10.88.0.2/24")
	if err != nil {
		panic(err)
	}
	return a
}()

// known records what the engine was told, like the name server would.
type known struct {
	mu    sync.Mutex
	names map[string]string
}

func (k *known) join(name string, at network.Address) (func(), error) {
	if name == "refuse" {
		return nil, errors.New("not this one")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.names[name] = at.String()
	return func() { k.mu.Lock(); defer k.mu.Unlock(); delete(k.names, name) }, nil
}

func (k *known) get(name string) string { k.mu.Lock(); defer k.mu.Unlock(); return k.names[name] }

var book = &known{names: map[string]string{}}

func listenAny(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := Listen(netip.AddrPortFrom(here, 0), false)
	if err != nil {
		t.Fatal(err)
	}
	return l.(*net.TCPListener)
}

// echo stands in for a container: it answers only once the caller has said
// everything, so it also shows that the end of one direction is passed on.
func echo(t *testing.T) uint16 {
	l := listenAny(t)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				b, _ := io.ReadAll(c)
				c.Write(b)
				c.Close()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort().Port()
}

func engine(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "f")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	socket := filepath.Join(dir, "ports.sock")
	go func() { done <- Serve(ctx, socket, book.join) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		os.RemoveAll(dir)
	})
	for range 200 {
		if _, err := os.Stat(socket); err == nil {
			return socket
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the engine did not start listening")
	return ""
}

func process(t *testing.T) *exec.Cmd {
	t.Helper()
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	return c
}

func ask(addr string, body []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() { c.Write(body); c.(*net.TCPConn).CloseWrite() }()
	return io.ReadAll(c)
}

func TestConnectionsArePassedOnUntilTheContainerEnds(t *testing.T) {
	socket, p := engine(t), process(t)
	a, b := listenAny(t), listenAny(t)
	one, two := a.Addr().String(), b.Addr().String()
	if err := Publish(t.Context(), socket, "web", p.Process.Pid, at, []Socket{a, b}, []uint16{echo(t), echo(t)}); err != nil {
		t.Fatal(err)
	}
	if got := book.get("web"); got != "10.88.0.2/24" {
		t.Fatalf("the container is known as %q", got)
	}
	a.Close() // only the engine holds them now
	b.Close()
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 MiB
	for _, addr := range []string{one, two, one} {
		if got, err := ask(addr, big); err != nil || !bytes.Equal(got, big) {
			t.Fatalf("%s: %d bytes came back, %v", addr, len(got), err)
		}
	}
	open, err := net.Dial("tcp", one)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	p.Process.Kill()
	p.Wait()
	for range 100 {
		if _, err = net.DialTimeout("tcp", one, time.Second); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err == nil {
		t.Fatal("the port stayed open after the container ended")
	}
	for i := 0; book.get("web") != ""; i++ {
		if i == 100 {
			t.Fatal("the name outlived the container")
		}
		time.Sleep(20 * time.Millisecond)
	}
	open.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := open.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("an open connection outlived the container: %v", err)
	}
	if l, err := Listen(netip.MustParseAddrPort(one), false); err != nil {
		t.Fatalf("the port cannot be used again: %v", err)
	} else {
		l.Close()
	}
}

func TestNothingBehindThePort(t *testing.T) {
	socket, p, l := engine(t), process(t), listenAny(t)
	gone := listenAny(t)
	port := gone.Addr().(*net.TCPAddr).AddrPort().Port()
	gone.Close()
	addr := l.Addr().String()
	if err := Publish(t.Context(), socket, "web", p.Process.Pid, at, []Socket{l}, []uint16{port}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if got, err := ask(addr, []byte("x")); err == nil {
		t.Fatalf("answered %q although nothing listens", got)
	}
}

func TestATakenPortIsNamed(t *testing.T) {
	l := listenAny(t)
	defer l.Close()
	_, err := Listen(l.Addr().(*net.TCPAddr).AddrPort(), false)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("%v", err)
	}
	if _, err := Listen(netip.MustParseAddrPort("192.0.2.1:8080"), false); err == nil || !strings.Contains(err.Error(), "not an address of this computer") {
		t.Fatalf("%v", err)
	}
}

func TestBadRequests(t *testing.T) {
	socket, p := engine(t), process(t)
	l := listenAny(t)
	defer l.Close()
	ls := []Socket{l}
	for what, err := range map[string]error{
		"a refused name":   Publish(t.Context(), socket, "refuse", p.Process.Pid, at, ls, []uint16{1}),
		"no name":          Publish(t.Context(), socket, "", p.Process.Pid, at, ls, []uint16{1}),
		"a missing socket": Publish(t.Context(), socket, "x", p.Process.Pid, at, ls, []uint16{1, 2}),
		"no such process":  Publish(t.Context(), socket, "x", 1<<22+1, at, ls, []uint16{1}),
		"no address":       Publish(t.Context(), socket, "x", p.Process.Pid, network.Address{}, ls, []uint16{1}),
	} {
		if err == nil {
			t.Errorf("accepted %s", what)
		}
	}
	for _, body := range []string{"", "x", "{}", `{"name":"x","ports":[1],"address":"10.88.0.2/24"}`, `{"name":"x","address":"127.0.0.1/24"}`, strings.Repeat("x", 16<<10)} {
		c, err := net.Dial("unixpacket", socket)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte(body))
		b := make([]byte, 1024)
		if n, _ := c.Read(b); !strings.Contains(string(b[:n]), `"error":`) {
			t.Errorf("accepted %.20q", body)
		}
		c.Close()
	}
	// After all that it still works.
	if err := Publish(t.Context(), socket, "x", p.Process.Pid, at, ls, []uint16{echo(t)}); err != nil {
		t.Fatal(err)
	}
}

func TestAContainerWithoutPortsIsKnownToo(t *testing.T) {
	socket, p := engine(t), process(t)
	if err := Publish(t.Context(), socket, "quiet", p.Process.Pid, at, nil, nil); err != nil || book.get("quiet") == "" {
		t.Fatalf("%q %v", book.get("quiet"), err)
	}
}
