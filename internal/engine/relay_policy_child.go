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
// One or two TCP streams, one admitted target, at most 16 UDP DNS questions.
// No host sockets, no resolver file edits or other address family.
func runPolicyRelayChild(p pairInput, channels []*net.UnixConn, deadline time.Time, out io.Writer) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	r := p.Route
	if len(channels) != r.count() {
		return errors.New("channel count mismatch")
	}
	// All accepted connections run independently with separate byte budgets.
	// On any failure cancel the entire batch, never silently accept a subset.
	run := func(open func() (*net.TCPConn, error)) error {
		results := make(chan error, len(channels))
		for i, ch := range channels {
			c, e := open()
			if e != nil {
				cancel()
				for _, u := range channels {
					u.Close()
				}
				for j := 0; j < i; j++ {
					<-results
				}
				return e
			}
			go func(c *net.TCPConn, ch *net.UnixConn) {
				v, e := bridgeRelayStreams(ctx, c, ch, relayDirectionLimit, deadline)
				if e == nil && (v.ToTarget < 1 || v.ToClient < 1) {
					e = errors.New("incomplete stream")
				}
				results <- e
			}(c, ch)
		}
		var failure error
		for range channels {
			if e := <-results; e != nil && failure == nil {
				failure = e
				cancel()
			}
		}
		return failure
	}
	if p.Role == "server" {
		e := run(func() (*net.TCPConn, error) {
			c, e := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Port)))
			if e != nil {
				return nil, e
			}
			return c.(*net.TCPConn), nil
		})
		if e != nil {
			return e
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
	e = run(l.AcceptTCP)
	dns.Close()
	served := <-done
	if e != nil || served < 1 {
		return errors.New("incomplete client streams or DNS exchange")
	}
	_, e = io.WriteString(out, "client-stream-complete\n")
	return e
}
