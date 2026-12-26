// Package names lets containers on one private network find each other by
// name. It answers for running containers of the asking container's own
// network and for nothing else, and it never asks another server.
package names

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/GoreeCloud/containers/network"
)

const (
	port     = 53
	maxQuery = 1232 // what resolvers send at most without asking
	// A container keeps its address while it exists, but one of the same name
	// can be made again with another, so answers are not kept for long.
	seconds = 1
)

// Server knows the running containers of every network.
type Server struct {
	// Listen opens the address that one network asks. Tests replace it.
	Listen func(netip.AddrPort) (net.PacketConn, error)

	mu       sync.Mutex
	networks map[netip.Addr]*zone
	closed   bool
}

type zone struct {
	conn net.PacketConn
	// A pointer for each entry, so that a container that has ended can never
	// take away the entry of one that was started after it.
	hosts map[string]*netip.Addr
}

// New makes a server that stops when ctx ends.
func New(ctx context.Context) *Server {
	s := &Server{networks: map[netip.Addr]*zone{}, Listen: func(a netip.AddrPort) (net.PacketConn, error) {
		return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
	}}
	context.AfterFunc(ctx, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = true
		for _, z := range s.networks {
			z.conn.Close()
		}
	})
	return s
}

// Add makes a container known on its network until the returned function is
// called.
func (s *Server) Add(name string, at network.Address) (func(), error) {
	name = strings.ToLower(name)
	ip, server := at.IP(), at.Server()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("the engine is stopping")
	}
	z := s.networks[server]
	if z == nil {
		conn, err := s.Listen(netip.AddrPortFrom(server, port))
		if err != nil {
			return nil, fmt.Errorf("answer names on this network: %w", err)
		}
		z = &zone{conn: conn, hosts: map[string]*netip.Addr{}}
		s.networks[server] = z
		go s.serve(z)
	}
	z.hosts[name] = &ip
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if z.hosts[name] == &ip {
			delete(z.hosts, name)
		}
	}, nil
}

// Ask answers one question for a container that does not ask this server
// itself, because it can also reach the internet. at is its place.
func (s *Server) Ask(at network.Address, query []byte) []byte {
	s.mu.Lock()
	z := s.networks[at.Server()]
	s.mu.Unlock()
	return s.answer(z, query)
}

func (s *Server) serve(z *zone) {
	b := make([]byte, maxQuery)
	for {
		n, from, err := z.conn.ReadFrom(b)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			continue
		}
		if out := s.answer(z, b[:n]); out != nil {
			z.conn.WriteTo(out, from)
		}
	}
}

func (s *Server) lookup(z *zone, name string) (netip.Addr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if z == nil {
		return netip.Addr{}, false
	}
	if ip := z.hosts[name]; ip != nil {
		return *ip, true
	}
	return netip.Addr{}, false
}

// answer returns nil for anything that does not deserve one.
func (s *Server) answer(z *zone, in []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(in)
	if err != nil || h.Response {
		return nil // an answer to an answer could go on for ever
	}
	out := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	if h.OpCode != 0 {
		out.RCode = dnsmessage.RCodeNotImplemented
		return pack(out, nil, nil)
	}
	q, err := p.Question()
	if err != nil {
		out.RCode = dnsmessage.RCodeFormatError
		return pack(out, nil, nil)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		out.RCode = dnsmessage.RCodeFormatError
		return pack(out, nil, nil)
	}
	out.Authoritative = true
	ip, ok := s.lookup(z, strings.ToLower(strings.TrimSuffix(q.Name.String(), ".")))
	switch {
	case !ok || q.Class != dnsmessage.ClassINET:
		// Also for names on the internet: it cannot be reached from here, and a
		// clear "no" is quicker than letting programs wait and try again.
		out.RCode = dnsmessage.RCodeNameError
		return pack(out, &q, nil)
	case q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL:
		return pack(out, &q, &ip)
	}
	return pack(out, &q, nil) // known, but has no such record, for example no IPv6
}

func pack(h dnsmessage.Header, q *dnsmessage.Question, ip *netip.Addr) []byte {
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	var err error
	if q != nil {
		err = errors.Join(b.StartQuestions(), b.Question(*q))
	}
	if ip != nil {
		err = errors.Join(err, b.StartAnswers(), b.AResource(
			dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: seconds}, dnsmessage.AResource{A: ip.As4()}))
	}
	out, finish := b.Finish()
	if errors.Join(err, finish) != nil {
		return nil
	}
	return out
}
