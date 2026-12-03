package engine

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/privatedns"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// The child is already in the pinned loopback-only namespace with no caps.
// One TCP stream, one admitted target, at most 16 UDP DNS questions.
// No host sockets, no resolver file edits or other address family.
func runPolicyRelayChild(p pairInput, ch *net.UnixConn, deadline time.Time, out io.Writer) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	r := p.Route
	if p.Role == "server" {
		c, e := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Port)))
		if e != nil {
			return e
		}
		v, e := bridgeRelayStreams(ctx, ch, c.(*net.TCPConn), relayDirectionLimit, deadline)
		if e != nil || v.ToTarget < 1 || v.ToClient < 1 {
			return errors.New("incomplete target stream")
		}
		_, e = io.WriteString(out, "server-stream-complete\n")
		return e
	}
	// Bind only the exact target alias in the source namespace. The unprivileged
	// DNS port is separate from standard OS DNS, explicitly used by the fixture.
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(r.Alias), Port: r.Port})
	if e != nil {
		return e
	}
	defer l.Close()
	dns, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1053})
	if e != nil {
		return e
	}
	defer dns.Close()
	if e = l.SetDeadline(deadline); e != nil {
		return e
	}
	if e = dns.SetDeadline(deadline); e != nil {
		return e
	}
	ip := netip.MustParseAddr(r.Alias)
	view := map[string][]netip.Addr{r.Service: {ip}}
	done := make(chan int, 1)
	go func() {
		served := 0
		defer func() { done <- served }()
		b := make([]byte, 513)
		for i := 0; i < 16; i++ {
			n, peer, e := dns.ReadFromUDP(b)
			if e != nil {
				return
			}
			if n > 512 || !peer.IP.IsLoopback() {
				continue
			}
			raw, _, _, e := privatedns.Resolve(view, b[:n])
			if e != nil {
				continue
			}
			if n, e = dns.WriteToUDP(raw, peer); e != nil || n != len(raw) {
				return
			}
			served++
		}
	}()
	c, e := l.AcceptTCP()
	if e != nil {
		dns.Close()
		<-done
		return e
	}
	v, e := bridgeRelayStreams(ctx, c, ch, relayDirectionLimit, deadline)
	dns.Close()
	served := <-done
	if e != nil || v.ToClient < 1 || v.ToTarget < 1 || served < 1 {
		return errors.New("incomplete client stream or DNS exchange")
	}
	_, e = io.WriteString(out, "client-stream-complete\n")
	return e
}
