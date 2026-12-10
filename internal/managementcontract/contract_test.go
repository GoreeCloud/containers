package managementcontract

import (
	"context"
	"errors"
	"testing"
	"time"
)

type gate func(context.Context, Binding) (bool, error)

func (g gate) AllowRead(c context.Context, b Binding) (bool, error) { return g(c, b) }

type reader func(context.Context, Binding) (Observation, error)

func (r reader) Read(c context.Context, b Binding) (Observation, error) { return r(c, b) }
func binding(host string) Binding {
	return Binding{Session: "session-a", Host: host, Request: "request-a", Kind: HostInventory, Expires: time.Now().Add(time.Minute)}
}
func allow(context.Context, Binding) (bool, error) { return true, nil }
func fixture(b Binding) Observation {
	return Observation{Host: b.Host, Request: b.Request, Version: "0.1.0", Observed: time.Now(), Available: true, Total: 1, Running: 1}
}
func contract(r reader) Contract {
	return Contract{gate(allow), gate(allow), gate(allow), gate(allow), r}
}
func TestTwoTargets(t *testing.T) {
	c := contract(func(_ context.Context, b Binding) (Observation, error) { return fixture(b), nil })
	for _, host := range []string{"laptop", "vps"} {
		b := binding(host)
		o, e := c.Read(context.Background(), b)
		if e != nil || o.Host != host || o.Running != 1 {
			t.Fatalf("unexpected result: %v %v", o, e)
		}
	}
}
func TestEveryGateRequired(t *testing.T) {
	for i := 0; i < 4; i++ {
		for _, g := range []Gate{nil, gate(func(context.Context, Binding) (bool, error) { return false, nil }), gate(func(context.Context, Binding) (bool, error) { return true, errors.New("private error") })} {
			called := false
			c := contract(func(_ context.Context, b Binding) (Observation, error) { called = true; return fixture(b), nil })
			slots := []*Gate{&c.Identity, &c.Mesh, &c.Privacy, &c.Security}
			*slots[i] = g
			o, e := c.Read(context.Background(), binding("laptop"))
			if called || e != ErrUnavailable || o != (Observation{}) {
				t.Fatal("gate failed open")
			}
		}
	}
}
func TestCrossTargetAndMalformedObservations(t *testing.T) {
	for _, mutate := range []func(*Observation){
		func(o *Observation) { o.Host = "vps" }, func(o *Observation) { o.Request = "other" },
		func(o *Observation) { o.Available = false }, func(o *Observation) { o.Total = 0 },
		func(o *Observation) { o.Uncertain = 1; o.Total = 2 }, func(o *Observation) { o.Version = "unknown" },
		func(o *Observation) { o.Observed = time.Now().Add(-time.Hour) },
		func(o *Observation) { o.Running = -1 },
	} {
		c := contract(func(_ context.Context, b Binding) (Observation, error) { o := fixture(b); mutate(&o); return o, nil })
		o, e := c.Read(context.Background(), binding("laptop"))
		if e != ErrUnavailable || o != (Observation{}) {
			t.Fatal("invalid observation disclosed")
		}
	}
}
func TestRevokedAfterRead(t *testing.T) {
	calls := 0
	c := contract(func(_ context.Context, b Binding) (Observation, error) { return fixture(b), nil })
	c.Identity = gate(func(context.Context, Binding) (bool, error) { calls++; return calls == 1, nil })
	o, e := c.Read(context.Background(), binding("laptop"))
	if calls != 2 || e != ErrUnavailable || o != (Observation{}) {
		t.Fatal("revoked observation disclosed")
	}
}
func TestExpiredAndCancelled(t *testing.T) {
	called := false
	c := contract(func(_ context.Context, b Binding) (Observation, error) { called = true; return fixture(b), nil })
	b := binding("laptop")
	b.Expires = time.Now().Add(-time.Second)
	if _, e := c.Read(context.Background(), b); e != ErrUnavailable {
		t.Fatal("expired accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := c.Read(ctx, binding("vps")); e != ErrUnavailable || called {
		t.Fatal("cancelled request read")
	}
}
