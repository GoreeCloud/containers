package hostreadiness

import (
	"context"
	"testing"
)

func TestUnifiedMembership(t *testing.T) {
	for _, v := range []struct {
		raw, want string
		valid     bool
	}{
		{"0::/user.slice/session.scope\n", "/user.slice/session.scope", true},
		{"0::/\n", "/", true},
		{"2:cpu:/x\n", "", false},
		{"0::/a/../b\n", "", false},
		{"0::relative\n", "", false},
		{"0::/a\n0::/b\n", "", false},
		{"0::/a\x00\n", "", false},
	} {
		got, e := unifiedMembership(v.raw)
		if (e == nil) != v.valid || got != v.want {
			t.Fatal(v, got, e)
		}
	}
}
func TestPIDObservation(t *testing.T) {
	for _, v := range []struct {
		raw          string
		found, valid bool
	}{
		{"12\n123\n", true, true}, {"123\n", false, true}, {"12\nbad\n", false, false}, {"0\n", false, true},
	} {
		got, e := pidObserved(v.raw, 12)
		if (e == nil) != v.valid || got != v.found {
			t.Fatal(v, got, e)
		}
	}
}
func TestCanceledDelegationObservation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, e := InspectDelegation(ctx); e == nil || r.DelegationVerified || r.DeploymentAuthorized {
		t.Fatal(r, e)
	}
}
