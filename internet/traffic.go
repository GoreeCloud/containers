package internet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nic = 1
	// Limits for one container, so that it cannot use up this computer's
	// memory or open files.
	maxStreams   = 512
	maxTalks     = 256 // over UDP
	maxOpening   = 64
	maxQuestions = 32
	bufferSize   = 256 << 10

	dialLimit = 10 * time.Second
	quiet     = 60 * time.Second // a UDP exchange ends after this silence
	port      = 53
)

// link carries one container's traffic.
type link struct {
	ctx     context.Context
	stack   *stack.Stack
	rules   func(netip.Addr) bool
	names   *resolver
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	streams chan struct{}
	talks   chan struct{}
	asked   chan struct{}
}

// carry moves packets between the container's device and this program until
// ctx or the device ends.
func (l *link) carry(ctx context.Context, device io.ReadWriteCloser) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.ctx = ctx
	l.streams, l.talks, l.asked = make(chan struct{}, maxStreams), make(chan struct{}, maxTalks), make(chan struct{}, maxQuestions)
	l.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer l.stack.Destroy()
	end := channel.New(512, MTU, "")
	defer end.Close()
	if err := l.setUp(end); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { device.Close() })
	defer stop()

	var writing sync.WaitGroup
	defer writing.Wait()
	defer cancel()
	writing.Go(func() {
		for {
			p := end.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			device.Write(v.AsSlice()) // a packet that is lost is sent again
			v.Release()
		}
	})
	b := make([]byte, MTU)
	for {
		n, err := device.Read(b)
		if ctx.Err() != nil {
			return ctx.Err()
		} else if err != nil {
			return err
		}
		if !wanted(b[:n]) {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[:n])})
		end.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
	}
}

func (l *link) setUp(end *channel.Endpoint) error {
	var problems []error
	try := func(err tcpip.Error) {
		if err != nil {
			problems = append(problems, errors.New(err.String()))
		}
	}
	try(l.stack.CreateNIC(nic, end))
	// It speaks for every address that the container may want to reach.
	try(l.stack.SetPromiscuousMode(nic, true))
	try(l.stack.SetSpoofing(nic, true))
	l.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: bufferSize, Max: bufferSize}
	try(l.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &receive))
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: bufferSize, Max: bufferSize}
	try(l.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &send))
	sack := tcpip.TCPSACKEnabled(true)
	try(l.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack))
	l.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(l.stack, bufferSize, maxOpening, l.stream).HandlePacket)
	l.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(l.stack, l.talk).HandlePacket)
	return errors.Join(problems...)
}

// wanted drops everything but TCP and UDP from the container's own address.
// An answer to a ping, for example, would come from here and mean nothing.
func wanted(b []byte) bool {
	h := header.IPv4(b)
	if len(b) < header.IPv4MinimumSize || !h.IsValid(len(b)) || h.SourceAddress() != Inside.Addr() {
		return false
	}
	t := h.TransportProtocol()
	return t == header.TCPProtocolNumber || t == header.UDPProtocolNumber
}

// take gets one of a limited number of places, or says that there is none.
func take(places chan struct{}) bool {
	select {
	case places <- struct{}{}:
		return true
	default:
		return false
	}
}

// stream deals with one TCP connection. The other side is reached first, so
// that the container sees a refusal as a refusal.
func (l *link) stream(r *tcp.ForwarderRequest) {
	to := r.ID().Local
	names := to == netip.AddrPortFrom(Server, port)
	if !names && !l.rules(to.Addr()) || !take(l.streams) {
		r.Complete(true)
		return
	}
	defer func() { <-l.streams }()
	var out net.Conn
	if !names {
		ctx, cancel := context.WithTimeout(l.ctx, dialLimit)
		defer cancel()
		var err error
		if out, err = l.dial(ctx, "tcp4", to.String()); err != nil {
			r.Complete(true)
			return
		}
		defer out.Close()
	}
	var queue waiter.Queue
	ep, err := r.CreateEndpoint(&queue)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&queue, ep)
	defer in.Close()
	if names {
		l.answerStream(in)
		return
	}
	ep.SocketOptions().SetKeepAlive(true)
	stop := context.AfterFunc(l.ctx, func() { in.Close(); out.Close() })
	defer stop()
	both(in, out)
}

type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// both passes data on in both directions. Each ends by itself, so that "I
// have said everything" is passed on while the answer still comes.
func both(a, b net.Conn) {
	var wait sync.WaitGroup
	one := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if h, ok := dst.(halfCloser); ok && err == nil {
			h.CloseWrite()
			return
		}
		a.Close()
		b.Close()
	}
	wait.Go(func() { one(a, b) })
	wait.Go(func() { one(b, a) })
	wait.Wait()
}

// talk deals with one UDP exchange. False makes the container see at once
// that nobody is there.
func (l *link) talk(r *udp.ForwarderRequest) bool {
	to := r.ID().Local
	names := to == netip.AddrPortFrom(Server, port)
	if !names && !l.rules(to.Addr()) || !take(l.talks) {
		return false
	}
	var queue waiter.Queue
	ep, err := r.CreateEndpoint(&queue)
	if err != nil {
		<-l.talks
		return true
	}
	in := gonet.NewUDPConn(&queue, ep)
	go func() {
		defer func() { <-l.talks }()
		defer in.Close()
		stop := context.AfterFunc(l.ctx, func() { in.Close() })
		defer stop()
		if names {
			l.answerTalk(in)
			return
		}
		out, err := l.dial(l.ctx, "udp4", to.String())
		if err != nil {
			return
		}
		defer out.Close()
		exchangePackets(l.ctx, in, out)
	}()
	return true
}

func exchangePackets(ctx context.Context, in, out net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { in.Close(); out.Close() })
	defer stop()
	defer cancel()
	// Either side keeps the exchange alive for both.
	idle := time.AfterFunc(quiet, cancel)
	defer idle.Stop()
	pass := func(dst, src net.Conn) {
		b := make([]byte, 64<<10)
		for {
			n, err := src.Read(b)
			if err != nil {
				cancel()
				return
			}
			idle.Reset(quiet)
			dst.Write(b[:n])
		}
	}
	var wait sync.WaitGroup
	wait.Go(func() { pass(out, in) })
	pass(in, out)
	wait.Wait()
}

func (l *link) answerTalk(in net.Conn) {
	b := make([]byte, maxQuestion)
	for {
		in.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := in.Read(b)
		if err != nil {
			return
		}
		if !take(l.asked) {
			continue
		}
		q := append([]byte(nil), b[:n]...)
		go func() {
			defer func() { <-l.asked }()
			if out := l.names.answer(l.ctx, q, false); out != nil {
				in.Write(out)
			}
		}()
	}
}

func (l *link) answerStream(in net.Conn) {
	b := make([]byte, maxQuestion)
	for {
		in.SetDeadline(time.Now().Add(10 * time.Second))
		q, err := read(in, b, true)
		if err != nil {
			return
		}
		out := l.names.answer(l.ctx, q, true)
		if out == nil || write(in, out, true) != nil {
			return
		}
	}
}
