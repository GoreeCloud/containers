package forward

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// UDP knows no connections. Packets from one place are taken for one exchange
// and sent on from a socket of its own, so that the container's answers find
// their way back.
const (
	// maxTalks limits the exchanges with one container at a time. Anyone can
	// begin one with a single packet and a false address. Beyond the limit the
	// one silent for longest gives way, so a flood never locks others out.
	maxTalks = 1024
	// An exchange ends after this silence. RFC 4787 asks for two minutes.
	quiet = 2 * time.Minute

	maxPacket = 64 << 10

	// Packets wait in the system until they are read, and what does not fit is
	// lost. By default only some 240 small ones fit, or 90 large ones. The
	// system gives what its own limit allows, usually twice the default, and
	// only uses the memory while packets wait.
	waiting = 4 << 20
)

// buffers are only held while a packet passes through. A thousand silent
// exchanges would otherwise keep 64 MiB.
var buffers = sync.Pool{New: func() any { b := make([]byte, maxPacket); return &b }}

// caller is one end of an exchange.
type caller struct {
	in   *net.UDPConn
	from netip.AddrPort
	at   netip.Addr // the address of this computer that it used
}

type talk struct {
	caller
	out   *net.UDPConn
	place *list.Element
}

// talks are the exchanges with one container.
type talks struct {
	limit int
	quiet time.Duration

	mu    sync.Mutex
	known map[caller]*talk
	order list.List // the one heard of last comes first
	wait  sync.WaitGroup
}

func newTalks() *talks { return &talks{limit: maxTalks, quiet: quiet, known: map[caller]*talk{}} }

// listen passes on what arrives at in until ctx ends.
func (t *talks) listen(ctx context.Context, in *net.UDPConn, to netip.AddrPort) {
	b, control := make([]byte, maxPacket), make([]byte, 128)
	for {
		n, c, _, from, err := in.ReadMsgUDPAddrPort(b, control)
		if ctx.Err() != nil {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if x := t.with(caller{in, from, used(control[:c])}, to); x != nil {
			// A refusal of an earlier packet is told now, in place of sending
			// this one. By now somebody may be there.
			if _, err := x.out.Write(b[:n]); errors.Is(err, unix.ECONNREFUSED) {
				x.out.Write(b[:n])
			}
		}
	}
}

// with finds the exchange with a caller or begins one.
func (t *talks) with(c caller, to netip.AddrPort) *talk {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.known[c]
	if x == nil {
		if len(t.known) >= t.limit {
			t.forget(t.order.Back().Value.(*talk))
		}
		// The socket is tied to the container's port, so nobody else on its
		// network can answer in its place.
		out, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
		if err != nil {
			return nil // out of open files, most likely; the packet is lost
		}
		out.SetReadBuffer(waiting)
		x = &talk{caller: c, out: out}
		x.place = t.order.PushFront(x)
		t.known[c] = x
		t.wait.Go(func() { t.answer(x) })
	}
	t.heard(x)
	return x
}

// heard and forget need the lock.
func (t *talks) heard(x *talk) {
	t.order.MoveToFront(x.place)
	x.out.SetReadDeadline(time.Now().Add(t.quiet))
}

func (t *talks) forget(x *talk) {
	if t.known[x.caller] == x { // the caller may have begun a new one
		delete(t.known, x.caller)
		t.order.Remove(x.place)
		x.out.Close()
	}
}

// answer passes the container's packets back until the exchange ends.
func (t *talks) answer(x *talk) {
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.forget(x)
	}()
	raw, err := x.out.SyscallConn()
	if err != nil {
		return
	}
	source := as(x.at)
	for {
		b, n, err := next(raw)
		if errors.Is(err, unix.ECONNREFUSED) {
			continue // nothing listens there, or not yet
		} else if err != nil {
			return
		}
		x.in.WriteMsgUDPAddrPort((*b)[:n], source, x.from)
		buffers.Put(b)
		t.mu.Lock()
		if t.known[x.caller] == x {
			t.heard(x)
		}
		t.mu.Unlock()
	}
}

// end closes every exchange. Nothing may listen any more by then.
func (t *talks) end() {
	t.mu.Lock()
	for _, x := range t.known {
		t.forget(x)
	}
	t.mu.Unlock()
	t.wait.Wait()
}

// next waits for a packet and takes a buffer only once there is one. The
// caller gives it back.
func next(raw syscall.RawConn) (b *[]byte, n int, err error) {
	waited := raw.Read(func(fd uintptr) bool {
		b = buffers.Get().(*[]byte)
		for {
			if n, err = unix.Read(int(fd), *b); err != unix.EINTR {
				break
			}
		}
		if err != nil {
			buffers.Put(b)
			b = nil
		}
		return err != unix.EAGAIN
	})
	if waited != nil {
		return nil, 0, waited
	}
	return b, n, err
}

// tellUsed makes the system say at which address of this computer a packet
// arrived. An answer has to come from there. On a socket for every address the
// system would otherwise pick one, and the caller would not recognise it.
func tellUsed(c *net.UDPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	level, option := unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO
	if c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().Is4() {
		level, option = unix.IPPROTO_IP, unix.IP_PKTINFO
	}
	var failed error
	if err := raw.Control(func(fd uintptr) { failed = unix.SetsockoptInt(int(fd), level, option, 1) }); err != nil {
		return err
	}
	return failed
}

// used reads what tellUsed asked for.
func used(control []byte) netip.Addr {
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return netip.Addr{}
	}
	for _, m := range messages {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo:
			return netip.AddrFrom4([4]byte(m.Data[4:8])) // after the number of the network device
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			a := netip.AddrFrom16([16]byte(m.Data[:16]))
			if a.IsMulticast() {
				return netip.Addr{} // nobody can answer as a group
			}
			if a.IsLinkLocalUnicast() { // means nothing without its device
				a = a.WithZone(strconv.Itoa(int(binary.NativeEndian.Uint32(m.Data[16:20]))))
			}
			return a
		}
	}
	return netip.Addr{}
}

// as makes the system send from a.
func as(a netip.Addr) []byte {
	switch {
	case a.Is4():
		return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: a.As4()})
	case a.Is6():
		device, _ := strconv.Atoi(a.Zone())
		return unix.PktInfo6(&unix.Inet6Pktinfo{Addr: a.As16(), Ifindex: uint32(device)})
	}
	return nil
}
