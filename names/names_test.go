package names

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/GoreeCloud/containers/network"
)

// lab is a server whose networks listen on ports of this computer.
func lab(t testing.TB) (*Server, func(server string) net.Addr) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx)
	where := map[string]net.Addr{}
	s.Listen = func(a netip.AddrPort) (net.PacketConn, error) {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err == nil {
			where[a.String()] = c.LocalAddr()
		}
		return c, err
	}
	return s, func(server string) net.Addr {
		if where[server] == nil {
			t.Fatalf("nothing answers at %s, only at %v", server, where)
		}
		return where[server]
	}
}

func address(t testing.TB, s string) network.Address {
	t.Helper()
	a, err := network.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// find asks the way programs do, through Go's own resolver.
func find(at net.Addr, name string) (string, error) {
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("udp", at.String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := r.LookupHost(ctx, name+".")
	return strings.Join(got, " "), err
}

func TestOnlyTheOwnNetworkIsAnswered(t *testing.T) {
	s, at := lab(t)
	for name, a := range map[string]string{"web": "10.88.0.2/24", "db": "10.88.0.3/24"} {
		if _, err := s.Add(name, address(t, a)); err != nil {
			t.Fatal(err)
		}
	}
	// The same name on another network is another container.
	leave, err := s.Add("web", address(t, "10.88.7.9/24"))
	if err != nil {
		t.Fatal(err)
	}
	one, other := at("10.88.0.1:53"), at("10.88.7.1:53")
	for _, x := range []struct {
		at         net.Addr
		name, want string
	}{{one, "web", "10.88.0.2"}, {one, "WEB", "10.88.0.2"}, {one, "db", "10.88.0.3"}, {other, "web", "10.88.7.9"},
		{other, "db", ""}, {one, "nobody", ""}, {one, "example.com", ""}, {one, "web.example.com", ""}} {
		began := time.Now()
		got, err := find(x.at, x.name)
		if got != x.want || (x.want == "") != (err != nil) {
			t.Errorf("%s: %q %v, want %q", x.name, got, err, x.want)
		}
		if took := time.Since(began); took > time.Second {
			t.Errorf("%s took %v; a program would seem to hang", x.name, took)
		}
	}
	leave()
	if got, err := find(other, "web"); err == nil {
		t.Errorf("a container that has ended is still found at %s", got)
	}
}

func TestAnOldContainerCannotRemoveANewOne(t *testing.T) {
	s, at := lab(t)
	old, err := s.Add("web", address(t, "10.88.0.2/24"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("web", address(t, "10.88.0.2/24")); err != nil {
		t.Fatal(err)
	}
	old() // the end of the first is noticed only now
	if got, err := find(at("10.88.0.1:53"), "web"); got != "10.88.0.2" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestQuestionsThatDeserveNoAddress(t *testing.T) {
	s, at := lab(t)
	if _, err := s.Add("web", address(t, "10.88.0.2/24")); err != nil {
		t.Fatal(err)
	}
	name := dnsmessage.MustNewName("web.")
	q := func(typ dnsmessage.Type, class dnsmessage.Class) dnsmessage.Question {
		return dnsmessage.Question{Name: name, Type: typ, Class: class}
	}
	ask := func(m dnsmessage.Message) *dnsmessage.Message {
		t.Helper()
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out := s.answer(s.networks[netip.MustParseAddr("10.88.0.1")], b)
		if out == nil {
			return nil
		}
		var r dnsmessage.Message
		if err := r.Unpack(out); err != nil {
			t.Fatal(err)
		}
		if r.ID != m.ID || !r.Response {
			t.Fatalf("%+v answers %+v", r.Header, m.Header)
		}
		return &r
	}
	h := dnsmessage.Header{ID: 77, RecursionDesired: true}
	a, aaaa := q(dnsmessage.TypeA, dnsmessage.ClassINET), q(dnsmessage.TypeAAAA, dnsmessage.ClassINET)
	if r := ask(dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{a}}); r == nil || len(r.Answers) != 1 {
		t.Fatalf("positive control: %+v", r)
	}
	// "No IPv6" must not sound like "no such name", or programs give up.
	if r := ask(dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{aaaa}}); r == nil || r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 0 {
		t.Errorf("IPv6: %+v", r)
	}
	for what, x := range map[string]struct {
		m    dnsmessage.Message
		want dnsmessage.RCode
	}{
		"two questions": {dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{a, aaaa}}, dnsmessage.RCodeFormatError},
		"no question":   {dnsmessage.Message{Header: h}, dnsmessage.RCodeFormatError},
		"another class": {dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{q(dnsmessage.TypeA, dnsmessage.ClassCHAOS)}}, dnsmessage.RCodeNameError},
		"an update":     {dnsmessage.Message{Header: dnsmessage.Header{ID: 77, OpCode: 5}, Questions: []dnsmessage.Question{a}}, dnsmessage.RCodeNotImplemented},
	} {
		if r := ask(x.m); r == nil || r.RCode != x.want || len(r.Answers) != 0 {
			t.Errorf("%s: %+v", what, r)
		}
	}
	if r := ask(dnsmessage.Message{Header: dnsmessage.Header{ID: 77, Response: true}, Questions: []dnsmessage.Question{a}}); r != nil {
		t.Errorf("answered an answer: %+v", r)
	}
	// Rubbish is dropped, and the next question still works.
	c, err := net.Dial("udp", at("10.88.0.1:53").String())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"", "x", strings.Repeat("\xff", 1500)} {
		c.Write([]byte(b))
	}
	if got, err := find(at("10.88.0.1:53"), "web"); got != "10.88.0.2" {
		t.Fatalf("after rubbish: %q %v", got, err)
	}
}

func FuzzAnswer(f *testing.F) {
	s, _ := lab(f)
	if _, err := s.Add("web", address(f, "10.88.0.2/24")); err != nil {
		f.Fatal(err)
	}
	z := s.networks[netip.MustParseAddr("10.88.0.1")]
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 1}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("web."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, in []byte) {
		out := s.answer(z, in)
		// Never much more than was asked, so it cannot be used to flood others.
		if len(out) > len(in)+64 {
			t.Fatalf("%d bytes became %d", len(in), len(out))
		}
		var r dnsmessage.Message
		if out != nil && r.Unpack(out) != nil {
			t.Fatal("an answer that cannot be read")
		}
	})
}
