package forward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func packets(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	l, err := Listen(netip.MustParseAddrPort(addr), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.(*net.UDPConn)
}

func portOf(c *net.UDPConn) uint16 { return c.LocalAddr().(*net.UDPAddr).AddrPort().Port() }

// parrot stands in for a container. It answers every packet with the same one,
// and "who" with the place it came from.
func parrot(t *testing.T, addr string) uint16 {
	c := packets(t, addr)
	go func() {
		b := make([]byte, maxPacket)
		for {
			n, from, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			if string(b[:n]) == "who" {
				c.WriteToUDPAddrPort([]byte(from.String()), from)
				continue
			}
			c.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	return portOf(c)
}

// call has one end tied to addr, so that it only hears answers from there.
func call(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.UDPConn)
}

func say(c net.Conn, body []byte, patience time.Duration) ([]byte, error) {
	if _, err := c.Write(body); err != nil {
		return nil, err
	}
	c.SetReadDeadline(time.Now().Add(patience))
	b := make([]byte, maxPacket)
	n, err := c.Read(b)
	return b[:n], err
}

func TestPacketsArePassedOnUntilTheContainerEnds(t *testing.T) {
	socket, p := engine(t), process(t)
	in, stream := packets(t, "127.0.0.1:0"), listenAny(t)
	addr := in.LocalAddr().String()
	if err := Publish(t.Context(), socket, "both", p.Process.Pid, at, []Socket{in, stream}, []uint16{parrot(t, "127.0.0.1:0"), echo(t)}); err != nil {
		t.Fatal(err)
	}
	in.Close() // only the engine holds them now
	stream.Close()
	one, two := call(t, addr), call(t, addr)
	for _, size := range []int{1, 0, 1400, 9000, 65507, 3} { // 65507 is the most that fits
		for i, c := range []*net.UDPConn{one, two} {
			body := bytes.Repeat([]byte{byte('a' + i)}, size)
			if got, err := say(c, body, 5*time.Second); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("%d bytes: %d came back, %v", size, len(got), err)
			}
		}
	}
	// Each caller has one place of its own for the container, and keeps it.
	a, _ := say(one, []byte("who"), 5*time.Second)
	b, _ := say(two, []byte("who"), 5*time.Second)
	again, _ := say(one, []byte("who"), 5*time.Second)
	if len(a) == 0 || bytes.Equal(a, b) || !bytes.Equal(a, again) {
		t.Fatalf("callers are seen as %s, %s and %s", a, b, again)
	}
	if got, err := ask(stream.Addr().String(), []byte("x")); err != nil || string(got) != "x" {
		t.Fatalf("TCP beside it: %q %v", got, err)
	}

	p.Process.Kill()
	p.Wait()
	for i := 0; ; i++ {
		l, err := Listen(netip.MustParseAddrPort(addr), true)
		if err == nil {
			l.Close()
			break
		} else if i == 100 {
			t.Fatalf("the port outlived the container: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Many callers may come at the same moment, also while we are busy. Here they
// all come before anybody reads.
func TestABurstIsNotLost(t *testing.T) {
	socket, p := engine(t), process(t)
	in := packets(t, "127.0.0.1:0")
	callers := make([]*net.UDPConn, 300)
	for i := range callers {
		callers[i] = call(t, in.LocalAddr().String())
		if _, err := fmt.Fprintf(callers[i], "caller %d", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := Publish(t.Context(), socket, "busy", p.Process.Pid, at, []Socket{in}, []uint16{parrot(t, "127.0.0.1:0")}); err != nil {
		t.Fatal(err)
	}
	for i, c := range callers {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 99)
		if n, err := c.Read(b); err != nil || string(b[:n]) != fmt.Sprintf("caller %d", i) {
			t.Fatalf("caller %d: %q %v", i, b[:n], err)
		}
	}
}

// The container's program may open its port later than we do.
func TestPacketsReachAProgramThatComesLater(t *testing.T) {
	socket, p := engine(t), process(t)
	in := packets(t, "127.0.0.1:0")
	later := packets(t, "127.0.0.1:0")
	port := portOf(later)
	later.Close()
	if err := Publish(t.Context(), socket, "late", p.Process.Pid, at, []Socket{in}, []uint16{port}); err != nil {
		t.Fatal(err)
	}
	c := call(t, in.LocalAddr().String())
	if got, err := say(c, []byte("early"), 200*time.Millisecond); err == nil {
		t.Fatalf("answered %q although nobody is there", got)
	}
	parrot(t, fmt.Sprintf("127.0.0.1:%d", port))
	if got, err := say(c, []byte("first"), 5*time.Second); err != nil || string(got) != "first" {
		t.Fatalf("the first packet was lost: %q %v", got, err)
	}
}

// A socket for every address must answer from the one that was asked.
func TestAnswersComeFromTheAddressThatWasAsked(t *testing.T) {
	socket, p := engine(t), process(t)
	places := map[string][]string{"0.0.0.0:0": {"127.0.0.1", "127.0.0.2", "127.1.2.3"}}
	if l, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		l.Close()
		places["[::]:0"] = []string{"::1"}
		places["[::1]:0"] = []string{"::1"}
	}
	for all, each := range places {
		in := packets(t, all)
		if err := Publish(t.Context(), socket, "every", p.Process.Pid, at, []Socket{in}, []uint16{parrot(t, "127.0.0.1:0")}); err != nil {
			t.Fatal(err)
		}
		for _, a := range each {
			c := call(t, net.JoinHostPort(a, fmt.Sprint(portOf(in))))
			if got, err := say(c, []byte("x"), 2*time.Second); err != nil || string(got) != "x" {
				t.Errorf("%s over %s: %q %v", a, all, got, err)
			}
		}
	}
}

// An IPv4 address never opens anything over IPv6.
func TestOnlyTheNamedKindOfAddressIsOpened(t *testing.T) {
	if l, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Skip("this computer has no IPv6")
	} else {
		l.Close()
	}
	for _, udp := range []bool{false, true} {
		four, err := Listen(netip.MustParseAddrPort("0.0.0.0:0"), udp)
		if err != nil {
			t.Fatal(err)
		}
		defer four.Close()
		var port uint16
		if udp {
			port = portOf(four.(*net.UDPConn))
		} else {
			port = four.(*net.TCPListener).Addr().(*net.TCPAddr).AddrPort().Port()
			if c, err := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", port), time.Second); err == nil {
				c.Close()
				t.Error("0.0.0.0 is open over IPv6 too")
			}
		}
		// Both can only be open at once if neither takes the other's place.
		six, err := Listen(netip.AddrPortFrom(netip.IPv6Unspecified(), port), udp)
		if err != nil {
			t.Errorf("udp %v: %v", udp, err)
			continue
		}
		six.Close()
	}
}

func TestATakenUDPPortIsNamed(t *testing.T) {
	in := packets(t, "127.0.0.1:0")
	addr := in.LocalAddr().String()
	if _, err := Listen(netip.MustParseAddrPort(addr), true); err == nil || !strings.Contains(err.Error(), addr+"/udp is already in use") {
		t.Fatalf("%v", err)
	}
	l, err := Listen(netip.MustParseAddrPort(addr), false)
	if err != nil {
		t.Fatalf("UDP stands in the way of TCP: %v", err)
	}
	l.Close()
}

func exchanges(t *testing.T, limit int, quiet time.Duration) (*talks, string) {
	t.Helper()
	in := packets(t, "127.0.0.1:0")
	x := newTalks()
	x.limit, x.quiet = limit, quiet
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	to := netip.AddrPortFrom(here, parrot(t, "127.0.0.1:0"))
	go func() { x.listen(ctx, in, to); close(done) }()
	t.Cleanup(func() {
		cancel()
		in.Close()
		<-done
		x.end()
		if len(x.known) != 0 || x.order.Len() != 0 {
			t.Errorf("%d and %d exchanges are left", len(x.known), x.order.Len())
		}
	})
	return x, in.LocalAddr().String()
}

func (t *talks) count() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.known) }

func TestAFloodLocksNobodyOut(t *testing.T) {
	x, addr := exchanges(t, 8, time.Minute)
	faithful := call(t, addr)
	first, err := say(faithful, []byte("who"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		c := call(t, addr)
		if got, err := say(c, []byte("new"), 5*time.Second); err != nil || string(got) != "new" {
			t.Fatalf("caller %d: %q %v", i, got, err)
		}
		if n := x.count(); n > 8 {
			t.Fatalf("%d exchanges at a time", n)
		}
		// Whoever keeps talking keeps its place.
		if got, err := say(faithful, []byte("who"), 5*time.Second); err != nil || !bytes.Equal(got, first) {
			t.Fatalf("after %d others: %s, not %s, %v", i, got, first, err)
		}
	}
}

func TestSilenceEndsAnExchange(t *testing.T) {
	x, addr := exchanges(t, 8, 150*time.Millisecond)
	c := call(t, addr)
	if _, err := say(c, []byte("x"), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	for i := 0; x.count() != 0; i++ {
		if i == 200 {
			t.Fatal("it never ended")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, err := say(c, []byte("back"), 5*time.Second); err != nil || string(got) != "back" {
		t.Fatalf("a new one did not begin: %q %v", got, err)
	}
}

func TestOnlyInternetSocketsAreTaken(t *testing.T) {
	for _, network := range []string{"unix", "unixgram", "unixpacket"} {
		name := t.TempDir() + "/s"
		var c interface{ File() (*os.File, error) }
		var err error
		if network == "unixgram" {
			c, err = net.ListenUnixgram(network, &net.UnixAddr{Name: name, Net: network})
		} else {
			c, err = net.ListenUnix(network, &net.UnixAddr{Name: name, Net: network})
		}
		if err != nil {
			t.Fatal(err)
		}
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		if s, err := taken(f); err == nil || s != nil {
			t.Errorf("%s was taken", network)
		}
		f.Close()
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := taken(f); err == nil || errors.Is(err, os.ErrClosed) {
		t.Errorf("a file was taken as a socket: %v", err)
	}
}

func FuzzUsed(f *testing.F) {
	f.Add(as(netip.MustParseAddr("192.0.2.1")))
	f.Add(as(netip.MustParseAddr("fe80::1%2")))
	f.Fuzz(func(t *testing.T, b []byte) { as(used(b)) })
}

func TestUsedAddress(t *testing.T) {
	for _, s := range []string{"192.0.2.1", "2001:db8::1", "fe80::1%2"} {
		if got := used(as(netip.MustParseAddr(s))); got.String() != s {
			t.Errorf("%s became %s", s, got)
		}
	}
	if got := used(as(netip.MustParseAddr("ff02::1"))); got.IsValid() {
		t.Errorf("would answer as %s", got)
	}
	if as(netip.Addr{}) != nil || used(nil).IsValid() {
		t.Error("made an address out of nothing")
	}
}
