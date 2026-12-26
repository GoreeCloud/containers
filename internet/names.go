package internet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxQuestion = 4 << 10
	maxAnswer   = 64 << 10
	askLimit    = 3 * time.Second
)

// resolver answers a container's questions about names. One without a dot is a
// container's; every other one goes to the servers that this computer uses, so
// a filter that the person has set up there counts for containers too.
type resolver struct {
	private func(query []byte) []byte // nil: this container has no private network
	allow   func(netip.Addr) bool
	servers func() []string
}

// answer returns nil for what does not deserve one.
func (r *resolver) answer(ctx context.Context, in []byte, stream bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(in)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil || h.OpCode != 0 {
		return refuse(h, nil, dnsmessage.RCodeFormatError)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return refuse(h, nil, dnsmessage.RCodeFormatError)
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if !strings.Contains(name, ".") {
		if r.private != nil && name != "" {
			if out := r.private(in); out != nil {
				return out
			}
			return refuse(h, &q, dnsmessage.RCodeServerFailure)
		}
		return refuse(h, &q, dnsmessage.RCodeNameError)
	}
	if inHouse(name) || !r.backwards(name) {
		return refuse(h, &q, dnsmessage.RCodeNameError)
	}
	for _, server := range r.servers() {
		for _, network := range []string{"udp", "tcp"} {
			if stream && network == "udp" {
				continue
			}
			out, err := exchange(ctx, network, server, in, q)
			if err != nil {
				break // try the next server
			}
			if stream || len(out) > 2 && out[2]&2 == 0 { // complete
				return r.clean(h, q, out)
			}
			return out // cut short: the container asks again over TCP
		}
	}
	return refuse(h, &q, dnsmessage.RCodeServerFailure)
}

// inHouse are names that only mean something at home. Their answers would tell
// a container about places it cannot reach anyway.
func inHouse(name string) bool {
	for _, end := range []string{"local", "localhost", "internal", "home.arpa", "lan", "ip6.arpa"} {
		if strings.HasSuffix(name, "."+end) {
			return true
		}
	}
	return false
}

// backwards allows asking for the name of an address only if the container
// could reach that address.
func (r *resolver) backwards(name string) bool {
	turned, ok := strings.CutSuffix(name, ".in-addr.arpa")
	if !ok {
		return true
	}
	parts := strings.Split(turned, ".")
	slices.Reverse(parts)
	a, err := netip.ParseAddr(strings.Join(parts, "."))
	return err == nil && r.allow(a)
}

// clean takes out addresses that the container may not or cannot use. A name
// on the internet that leads home is a known trick, and private names of this
// computer are nobody else's business.
func (r *resolver) clean(h dnsmessage.Header, q dnsmessage.Question, out []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		return refuse(h, &q, dnsmessage.RCodeServerFailure)
	}
	removed, private := false, false
	keep := func(in []dnsmessage.Resource) []dnsmessage.Resource {
		var kept []dnsmessage.Resource
		for _, x := range in {
			switch b := x.Body.(type) {
			case *dnsmessage.AResource:
				if !r.allow(netip.AddrFrom4(b.A)) {
					removed, private = true, true
					continue
				}
			case *dnsmessage.AAAAResource:
				removed = true // containers have no IPv6
				continue
			}
			kept = append(kept, x)
		}
		return kept
	}
	m.Answers, m.Additionals = keep(m.Answers), keep(m.Additionals)
	if private && len(m.Answers) == 0 {
		return refuse(h, &q, dnsmessage.RCodeNameError)
	}
	if !removed {
		return out
	}
	b, err := m.Pack()
	if err != nil {
		return refuse(h, &q, dnsmessage.RCodeServerFailure)
	}
	return b
}

func refuse(h dnsmessage.Header, q *dnsmessage.Question, code dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code,
	})
	if q != nil {
		if errors.Join(b.StartQuestions(), b.Question(*q)) != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// exchange asks one server. The number that ties an answer to its question is
// our own, so that a container cannot choose one that others could guess.
func exchange(ctx context.Context, network, server string, in []byte, q dnsmessage.Question) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	end, _ := ctx.Deadline()
	c.SetDeadline(end)
	ask := bytes.Clone(in)
	var id [2]byte
	rand.Read(id[:])
	copy(ask, id[:])
	stream := network == "tcp"
	if err := write(c, ask, stream); err != nil {
		return nil, err
	}
	b := make([]byte, maxAnswer)
	for {
		out, err := read(c, b, stream)
		if err != nil {
			return nil, err
		}
		var p dnsmessage.Parser
		h, err := p.Start(out)
		if err != nil || !h.Response || h.ID != binary.BigEndian.Uint16(id[:]) {
			continue // not for us
		}
		if got, err := p.Question(); err != nil || got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
			continue
		}
		copy(out, in[:2])
		return out, nil
	}
}

// Over TCP each message is preceded by its length.
func write(w io.Writer, b []byte, stream bool) error {
	if stream {
		b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}
	_, err := w.Write(b)
	return err
}

func read(r io.Reader, b []byte, stream bool) ([]byte, error) {
	if !stream {
		n, err := r.Read(b)
		return b[:n], err
	}
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n > len(b) {
		return nil, errors.New("too long")
	}
	_, err := io.ReadFull(r, b[:n])
	return b[:n], err
}

// ownServers reads which name servers this computer uses. It is read for each
// question, because that changes when a laptop moves.
func ownServers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	for sc := bufio.NewScanner(io.LimitReader(f, 64<<10)); sc.Scan() && len(out) < 3; {
		w := strings.Fields(sc.Text())
		if len(w) < 2 || w[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(w[1]); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53).String())
		}
	}
	return out
}
