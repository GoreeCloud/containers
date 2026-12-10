package managementcontract

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/nativeobservation"
	"testing"
	"time"
)

type nativeReader func(context.Context, Binding) (NativeSessionObservation, error)

func (r nativeReader) ReadNativeSession(c context.Context, b Binding) (NativeSessionObservation, error) {
	return r(c, b)
}
func nativeBinding(host string) Binding {
	b := binding(host)
	b.Kind = NativeSession
	b.Resource = "opaque-enrolled-session-a"
	return b
}
func nativeFixture(b Binding) NativeSessionObservation {
	return NativeSessionObservation{b.Host, b.Request, b.Resource, time.Now(), nativeobservation.Report{Scope: nativeobservation.Scope, ReadOnly: true, Expected: 3, Running: 2, Stopped: 1, BindingsObserved: true}}
}
func TestNativeSessionBinding(t *testing.T) {
	c := NativeSessionContract{gate(allow), gate(allow), gate(allow), gate(allow), nativeReader(func(_ context.Context, b Binding) (NativeSessionObservation, error) { return nativeFixture(b), nil })}
	for _, h := range []string{"laptop", "vps"} {
		o, e := c.Read(context.Background(), nativeBinding(h))
		if e != nil || o.Host != h || o.Report.Expected != 3 {
			t.Fatal(o, e)
		}
	}
	for _, mut := range []func(*NativeSessionObservation){
		func(o *NativeSessionObservation) { o.Host = "other" },
		func(o *NativeSessionObservation) { o.Request = "other" },
		func(o *NativeSessionObservation) { o.Resource = "other" },
		func(o *NativeSessionObservation) { o.Observed = time.Now().Add(-time.Hour) },
		func(o *NativeSessionObservation) { o.Report.Scope = "host-wide" },
		func(o *NativeSessionObservation) { o.Report.Expected = 0 },
		func(o *NativeSessionObservation) { o.Report.DeploymentAuthorized = true },
	} {
		c.Reader = nativeReader(func(_ context.Context, b Binding) (NativeSessionObservation, error) {
			o := nativeFixture(b)
			mut(&o)
			return o, nil
		})
		if o, e := c.Read(context.Background(), nativeBinding("laptop")); e != ErrUnavailable || o != (NativeSessionObservation{}) {
			t.Fatal("invalid binding disclosed")
		}
	}
}
func TestNativeSessionAllGatesAndRevocation(t *testing.T) {
	for i := 0; i < 4; i++ {
		for _, g := range []Gate{nil, gate(func(context.Context, Binding) (bool, error) { return false, nil }), gate(func(context.Context, Binding) (bool, error) { return true, errors.New("private") })} {
			called := false
			c := NativeSessionContract{gate(allow), gate(allow), gate(allow), gate(allow), nativeReader(func(_ context.Context, b Binding) (NativeSessionObservation, error) {
				called = true
				return nativeFixture(b), nil
			})}
			slots := []*Gate{&c.Identity, &c.Mesh, &c.Privacy, &c.Security}
			*slots[i] = g
			if o, e := c.Read(context.Background(), nativeBinding("vps")); called || e != ErrUnavailable || o != (NativeSessionObservation{}) {
				t.Fatal("gate failed open")
			}
		}
		calls := 0
		c := NativeSessionContract{gate(allow), gate(allow), gate(allow), gate(allow), nativeReader(func(_ context.Context, b Binding) (NativeSessionObservation, error) { return nativeFixture(b), nil })}
		slots := []*Gate{&c.Identity, &c.Mesh, &c.Privacy, &c.Security}
		*slots[i] = gate(func(context.Context, Binding) (bool, error) { calls++; return calls == 1, nil })
		if o, e := c.Read(context.Background(), nativeBinding("vps")); calls != 2 || e != ErrUnavailable || o != (NativeSessionObservation{}) {
			t.Fatal("revoked report disclosed")
		}
	}
}

func TestObservationKindsNeverInterchange(t *testing.T) {
	called := false
	n := NativeSessionContract{gate(allow), gate(allow), gate(allow), gate(allow), nativeReader(func(_ context.Context, b Binding) (NativeSessionObservation, error) {
		called = true
		return nativeFixture(b), nil
	})}
	if _, e := n.Read(context.Background(), binding("laptop")); e != ErrUnavailable || called {
		t.Fatal("host scope accepted for native")
	}
	b := nativeBinding("laptop")
	b.Resource = ""
	if _, e := n.Read(context.Background(), b); e != ErrUnavailable || called {
		t.Fatal("missing session resource accepted")
	}
	c := contract(func(_ context.Context, b Binding) (Observation, error) { called = true; return fixture(b), nil })
	if _, e := c.Read(context.Background(), nativeBinding("laptop")); e != ErrUnavailable || called {
		t.Fatal("native scope accepted for inventory")
	}
	n.Identity = gate(func(_ context.Context, b Binding) (bool, error) {
		return b.Kind == NativeSession && b.Resource == "opaque-enrolled-session-a", nil
	})
	b = nativeBinding("laptop")
	b.Resource = "other"
	if _, e := n.Read(context.Background(), b); e != ErrUnavailable || called {
		t.Fatal("unauthorized session resource accepted")
	}
}
