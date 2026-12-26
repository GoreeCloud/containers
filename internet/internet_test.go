package internet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/GoreeCloud/containers/handover"
)

func TestRules(t *testing.T) {
	r := &rules{addresses: func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.114.7"), Mask: net.CIDRMask(24, 32)}}, nil
	}}
	for a, want := range map[string]bool{
		"1.1.1.1": true, "93.184.216.34": true, "203.0.114.8": true,
		"203.0.114.7": false, // this computer
		"127.0.0.1":   false, "10.0.0.1": false, "192.168.1.1": false, "172.17.0.1": false, "100.64.0.1": false,
		"169.254.169.254": false, "168.63.129.16": false, "0.0.0.0": false, "255.255.255.255": false, "224.0.0.1": false,
		"10.87.0.1": false, "10.88.0.1": false, "192.0.2.1": false, "198.18.0.1": false, "240.0.0.1": false,
		"::ffff:10.0.0.1": false, "::ffff:203.0.114.7": false, "2606:4700::1111": false,
	} {
		if got := r.allow(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	r = &rules{addresses: func() ([]net.Addr, error) { return nil, errors.New("no") }}
	if r.allow(netip.MustParseAddr("1.1.1.1")) {
		t.Error("allowed without knowing this computer's own addresses")
	}
}

// wire connects two ends like a cable. It is the device of a container.
type wire struct {
	in, out chan []byte
	done    chan struct{}
	once    *sync.Once
}

func newWire() (wire, wire) {
	a, b, done, once := make(chan []byte, 256), make(chan []byte, 256), make(chan struct{}), new(sync.Once)
	return wire{a, b, done, once}, wire{b, a, done, once}
}

func (w wire) Read(b []byte) (int, error) {
	select {
	case p := <-w.in:
		return copy(b, p), nil
	case <-w.done:
		return 0, io.EOF
	}
}

func (w wire) Write(b []byte) (int, error) {
	select {
	case w.out <- bytes.Clone(b):
		return len(b), nil
	case <-w.done:
		return 0, io.EOF
	}
}

func (w wire) Close() error { w.once.Do(func() { close(w.done) }); return nil }

// container is a second network stack that plays the container's part.
type container struct {
	*stack.Stack
	wire wire
}

func start(t *testing.T, l *link) container {
	t.Helper()
	ours, theirs := newWire()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- l.carry(ctx, ours) }()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	end := channel.New(256, MTU, "")
	s.CreateNIC(1, end)
	s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: Inside}, stack.AddressProperties{})
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	go func() {
		for {
			p := end.ReadContext(ctx)
			if p == nil {
				return
			}
			theirs.Write(p.ToView().AsSlice())
			p.DecRef()
		}
	}()
	go func() {
		b := make([]byte, MTU)
		for {
			n, err := theirs.Read(b)
			if err != nil {
				return
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[:n])})
			end.InjectInbound(ipv4.ProtocolNumber, p)
			p.DecRef()
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Error("it did not end")
		}
		s.Destroy()
	})
	return container{s, theirs}
}

func (c container) dial(ctx context.Context, to string) (*gonet.TCPConn, error) {
	a := netip.MustParseAddrPort(to)
	return gonet.DialContextTCP(ctx, c.Stack, tcpip.FullAddress{NIC: 1, Addr: a.Addr(), Port: a.Port()}, ipv4.ProtocolNumber)
}

func (c container) dialUDP(t *testing.T, to string) *gonet.UDPConn {
	a := netip.MustParseAddrPort(to)
	u, err := gonet.DialUDP(c.Stack, nil, &tcpip.FullAddress{NIC: 1, Addr: a.Addr(), Port: a.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

// world stands for the internet: every allowed address leads to one server.
type world struct {
	stream net.Listener
	packet net.PacketConn
	asked  sync.Map
	count  atomic.Int32
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{}
	var err error
	if w.stream, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if w.packet, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.stream.Close(); w.packet.Close() })
	go func() { // says back what it hears
		for {
			c, err := w.stream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				c.Write(b)
			}()
		}
	}()
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := w.packet.ReadFrom(b)
			if err != nil {
				return
			}
			w.packet.WriteTo(b[:n], from)
		}
	}()
	return w
}

func (w *world) dial(ctx context.Context, network, address string) (net.Conn, error) {
	w.asked.Store(address, true)
	w.count.Add(1)
	var d net.Dialer
	if strings.HasSuffix(address, ":9") {
		return nil, errors.New("refused")
	}
	if network == "udp4" {
		return d.DialContext(ctx, network, w.packet.LocalAddr().String())
	}
	return d.DialContext(ctx, network, w.stream.Addr().String())
}

func only(allowed ...string) func(netip.Addr) bool {
	return func(a netip.Addr) bool {
		for _, x := range allowed {
			if a.String() == x {
				return true
			}
		}
		return false
	}
}

func TestStreams(t *testing.T) {
	w := newWorld(t)
	c := start(t, &link{rules: only("1.2.3.4"), dial: w.dial, names: &resolver{}})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<18) // 4 MiB
	var wait sync.WaitGroup
	for range 4 {
		wait.Go(func() {
			s, err := c.dial(ctx, "1.2.3.4:443")
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			go func() { s.Write(data); s.CloseWrite() }()
			if b, err := io.ReadAll(s); err != nil || !bytes.Equal(b, data) {
				t.Error("came back changed", len(b), err)
			}
		})
	}
	wait.Wait()

	for _, to := range []string{"10.0.0.1:80", "169.254.169.254:80", "10.87.0.1:80", "1.2.3.5:80", "1.2.3.4:9"} {
		began := time.Now()
		if s, err := c.dial(ctx, to); err == nil {
			s.Close()
			t.Errorf("%s was reached", to)
		} else if !strings.Contains(err.Error(), "refused") || time.Since(began) > time.Second {
			t.Errorf("%s: %v after %v", to, err, time.Since(began))
		}
		if _, ok := w.asked.Load(to); ok != (to == "1.2.3.4:9") {
			t.Errorf("%s: was it tried? %v", to, ok)
		}
	}
}

func TestThisComputerIsNotReached(t *testing.T) {
	w := newWorld(t)
	c := start(t, &link{rules: (&rules{addresses: net.InterfaceAddrs}).allow, dial: w.dial, names: &resolver{}})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if s, err := c.dial(ctx, "127.0.0.1:80"); err == nil {
		s.Close()
		t.Error("this computer was reached")
	}
	if n := w.count.Load(); n != 0 {
		t.Error("connections were made:", n)
	}
}

func TestStreamsAreLimited(t *testing.T) {
	w := newWorld(t)
	c := start(t, &link{rules: only("1.2.3.4"), dial: w.dial, names: &resolver{}})
	var open []io.Closer
	defer func() {
		for _, s := range open {
			s.Close()
		}
	}()
	for i := range maxStreams + 5 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		s, err := c.dial(ctx, "1.2.3.4:443")
		cancel()
		if (err == nil) != (i < maxStreams) {
			t.Fatalf("connection %d: %v", i, err)
		}
		if err == nil {
			open = append(open, s)
		}
	}
	open[0].Close()
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := c.dial(ctx, "1.2.3.4:443")
	if err != nil {
		t.Fatal("a free place was not given again:", err)
	}
	open = append(open, s)
}

func TestTalks(t *testing.T) {
	w := newWorld(t)
	c := start(t, &link{rules: only("1.2.3.4"), dial: w.dial, names: &resolver{}})
	u := c.dialUDP(t, "1.2.3.4:123")
	for _, size := range []int{1, 1400, 9000, 60000} {
		msg := bytes.Repeat([]byte{7}, size)
		u.Write(msg)
		b := make([]byte, 64<<10)
		u.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := u.Read(b); err != nil || !bytes.Equal(b[:n], msg) {
			t.Errorf("%d bytes: %d %v", size, n, err)
		}
	}
	u = c.dialUDP(t, "10.0.0.1:123")
	u.Write([]byte("x"))
	u.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := u.Read(make([]byte, 10)); err == nil {
		t.Error("a private address answered")
	}
	if _, ok := w.asked.Load("10.0.0.1:123"); ok {
		t.Error("a private address was tried")
	}
}

func TestOnlyTheContainersOwnPackets(t *testing.T) {
	w := newWorld(t)
	c := start(t, &link{rules: func(netip.Addr) bool { return true }, dial: w.dial, names: &resolver{}})
	packet := func(proto byte, src string) []byte {
		b := make([]byte, 60)
		h := header.IPv4(b)
		h.Encode(&header.IPv4Fields{TotalLength: 60, TTL: 64, Protocol: proto, SrcAddr: netip.MustParseAddr(src), DstAddr: netip.MustParseAddr("1.2.3.4")})
		h.SetChecksum(^h.CalculateChecksum())
		b[20] = 8 // as a ping
		return b
	}
	if !wanted(packet(6, "10.87.0.2")) {
		t.Fatal("the control packet was dropped")
	}
	for name, b := range map[string][]byte{
		"ping": packet(1, "10.87.0.2"), "another sender": packet(6, "10.88.0.2"), "SCTP": packet(132, "10.87.0.2"),
		"IPv6": append([]byte{0x60}, make([]byte, 59)...), "empty": {}, "short": {0x45, 0}, "too long": func() []byte { b := packet(6, "10.87.0.2"); b[2] = 0xff; return b }(),
	} {
		if wanted(b) {
			t.Error(name, "was taken")
		}
		c.wire.Write(b)
	}
	time.Sleep(100 * time.Millisecond)
	if n := w.count.Load(); n != 0 {
		t.Error("connections were made:", n)
	}
}

func FuzzPackets(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 87, 0, 2, 1, 2, 3, 4, 0, 80, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		ours, theirs := newWire()
		l := &link{rules: func(netip.Addr) bool { return true }, names: &resolver{servers: func() []string { return nil }},
			dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no") }}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { l.carry(ctx, ours); close(done) }()
		if len(b) >= 20 { // make it interesting: from the right sender, with a right sum
			b = bytes.Clone(b)
			b[0], b[2], b[3] = 0x40|b[0]&15, byte(len(b)>>8), byte(len(b))
			copy(b[12:], []byte{10, 87, 0, 2})
			if h := header.IPv4(b); int(h.HeaderLength()) <= len(b) && h.HeaderLength() >= 20 {
				h.SetChecksum(0)
				h.SetChecksum(^h.CalculateChecksum())
			}
		}
		theirs.Write(b)
		theirs.Write(b)
		time.Sleep(200 * time.Microsecond)
		cancel()
		<-done
	})
}

// Names.

func question(name string, kind dnsmessage.Type) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

// server answers names in different ways.
func server(t *testing.T) (string, *sync.Map) {
	t.Helper()
	asked := new(sync.Map)
	reply := func(in []byte, stream bool) [][]byte {
		var m dnsmessage.Message
		if m.Unpack(in) != nil {
			return nil
		}
		q := m.Questions[0]
		asked.Store(strings.ToLower(q.Name.String()), true)
		m.Response, m.RecursionAvailable = true, true
		head := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		a := func(ip string) dnsmessage.Resource {
			return dnsmessage.Resource{Header: head, Body: &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}}
		}
		switch strings.ToLower(q.Name.String()) {
		case "good.example.":
			m.Answers = []dnsmessage.Resource{a("1.2.3.4")}
		case "home.example.":
			m.Answers = []dnsmessage.Resource{a("192.168.1.1")}
		case "mixed.example.":
			m.Answers = []dnsmessage.Resource{a("192.168.1.1"), a("1.2.3.4")}
		case "six.example.":
			m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.AAAAResource{}}}
		case "text.example.":
			m.Answers = []dnsmessage.Resource{{Header: head, Body: &dnsmessage.TXTResource{TXT: []string{"hello"}}}}
		case "large.example.":
			if m.Truncated = !stream; stream {
				for i := range 200 {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.TXTResource{TXT: []string{fmt.Sprint(i, strings.Repeat("x", 100))}}})
				}
			}
		case "forged.example.": // first a lie with another number, then the truth
			lie := m
			lie.ID++
			lie.Answers = []dnsmessage.Resource{a("1.2.3.5")}
			bad, _ := lie.Pack()
			m.Answers = []dnsmessage.Resource{a("1.2.3.4")}
			b, _ := m.Pack()
			return [][]byte{bad, b}
		default:
			m.RCode = dnsmessage.RCodeNameError
		}
		b, _ := m.Pack()
		return [][]byte{b}
	}
	p, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", p.LocalAddr().String())
	if err != nil {
		t.Skip("the same port was not free twice")
	}
	t.Cleanup(func() { p.Close(); l.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := p.ReadFrom(b)
			if err != nil {
				return
			}
			for _, out := range reply(b[:n], false) {
				p.WriteTo(out, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 4096)
			if in, err := read(c, b, true); err == nil {
				for _, out := range reply(in, true) {
					write(c, out, true)
				}
			}
			c.Close()
		}
	}()
	return p.LocalAddr().String(), asked
}

func TestNames(t *testing.T) {
	addr, asked := server(t)
	r := &resolver{allow: only("1.2.3.4", "1.2.3.5", "8.8.8.8"), servers: func() []string { return []string{"127.0.0.1:1", addr} },
		private: func(q []byte) []byte { return append([]byte("private "), q...) }}
	c := start(t, &link{rules: r.allow, dial: newWorld(t).dial, names: r})
	ask := func(name string, kind dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		u := c.dialUDP(t, "10.87.0.1:53")
		u.Write(question(name, kind))
		b := make([]byte, 64<<10)
		u.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := u.Read(b)
		if err != nil {
			t.Fatal(name, err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(b[:n]); err != nil || m.ID != 77 || !m.Response || len(m.Questions) != 1 {
			t.Fatal(name, err, m)
		}
		return m
	}
	for name, c := range map[string]struct {
		kind    dnsmessage.Type
		code    dnsmessage.RCode
		answers int
		asked   bool
	}{
		"good.example.":              {dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1, true},
		"GOOD.example.":              {dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1, true},
		"home.example.":              {dnsmessage.TypeA, dnsmessage.RCodeNameError, 0, true},
		"mixed.example.":             {dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1, true},
		"six.example.":               {dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, 0, true},
		"text.example.":              {dnsmessage.TypeTXT, dnsmessage.RCodeSuccess, 1, true},
		"forged.example.":            {dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1, true},
		"none.example.":              {dnsmessage.TypeA, dnsmessage.RCodeNameError, 0, true},
		"printer.local.":             {dnsmessage.TypeA, dnsmessage.RCodeNameError, 0, false},
		"router.home.arpa.":          {dnsmessage.TypeA, dnsmessage.RCodeNameError, 0, false},
		"1.1.168.192.in-addr.arpa.":  {dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0, false},
		"8.8.8.8.in-addr.arpa.":      {dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0, true},
		"not.a.number.in-addr.arpa.": {dnsmessage.TypePTR, dnsmessage.RCodeNameError, 0, false},
	} {
		m := ask(name, c.kind)
		if m.RCode != c.code || len(m.Answers) != c.answers {
			t.Errorf("%s: %v %v", name, m.RCode, m.Answers)
		}
		if _, ok := asked.Load(strings.ToLower(name)); ok != c.asked {
			t.Errorf("%s: was the server asked? %v", name, ok)
		}
	}
	if m := ask("mixed.example.", dnsmessage.TypeA); m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{1, 2, 3, 4} {
		t.Error("the wrong address was kept", m.Answers)
	}
	if m := ask("forged.example.", dnsmessage.TypeA); m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{1, 2, 3, 4} {
		t.Error("an answer with the wrong number was believed", m.Answers)
	}

	// A long answer is cut short first, and whole over TCP.
	if m := ask("large.example.", dnsmessage.TypeTXT); !m.Truncated {
		t.Error("not marked as cut short")
	}
	s, err := c.dial(t.Context(), "10.87.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	write(s, question("large.example.", dnsmessage.TypeTXT), true)
	b := make([]byte, 64<<10)
	out, err := read(s, b, true)
	var m dnsmessage.Message
	if err != nil || m.Unpack(out) != nil || len(m.Answers) != 200 {
		t.Error("over TCP:", err, len(m.Answers))
	}

	// Names without a dot belong to containers.
	q := question("db.", dnsmessage.TypeA)
	if out := r.answer(t.Context(), q, false); !bytes.HasPrefix(out, []byte("private ")) {
		t.Errorf("%q", out)
	}
	if _, ok := asked.Load("db."); ok {
		t.Error("a container's name was told to a server outside")
	}
	r.private = nil
	if m := ask("db.", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeNameError {
		t.Error(m.RCode)
	}
	r.servers = func() []string { return nil }
	if m := ask("good.example.", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeServerFailure {
		t.Error("without a server:", m.RCode)
	}
}

func FuzzNames(f *testing.F) {
	f.Add(question("good.example.", dnsmessage.TypeA))
	f.Add(question("db.", dnsmessage.TypeAAAA))
	r := &resolver{allow: only(), servers: func() []string { return nil }}
	f.Fuzz(func(t *testing.T, b []byte) {
		r.answer(context.Background(), b, false)
		var p dnsmessage.Parser
		if h, err := p.Start(b); err == nil {
			if q, err := p.Question(); err == nil {
				r.clean(h, q, b)
			}
		}
	})
}

func TestManage(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runs, ends := make(chan string, 9), make(chan bool, 9)
	go Manage(ctx, socket, func(ctx context.Context, name, address string, device *os.File) error {
		runs <- name + " " + address
		if len(runs) < 2 { // the first one fails
			return errors.New("crashed")
		}
		<-ctx.Done()
		ends <- true
		return nil
	})
	p := exec.Command("sleep", "60")
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Process.Kill()
	process, err := unix.PidfdOpen(p.Process.Pid, 0)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Close(process)
	device, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	fd := int(device.Fd())
	for what, o := range map[string]struct {
		offer offer
		files []int
	}{"no name": {offer{}, []int{fd, process}}, "one file": {offer{Name: "a"}, []int{fd}}, "three files": {offer{Name: "a"}, []int{fd, fd, process}}, "a wrong address": {offer{"a", "10.0.0.1/8"}, []int{fd, process}}} {
		if _, err := handover.Send(ctx, socket, o.offer, o.files...); err == nil {
			t.Error("accepted", what)
		}
	}
	if len(runs) != 0 {
		t.Fatal("something was started for a request that was refused")
	}
	if _, err := handover.Send(ctx, socket, offer{"web", "10.88.0.2/24"}, fd, process); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if len(runs) != 2 || <-runs != "web 10.88.0.2/24" {
		t.Error("it was not started again after a crash")
	}
	p.Process.Kill()
	p.Wait()
	select {
	case <-ends:
	case <-time.After(5 * time.Second):
		t.Error("it went on after the container had ended")
	}
}
