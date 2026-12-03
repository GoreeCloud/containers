package stack

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
)

const routeHeader = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"

func TestMainIPv4RouteObservation(t *testing.T) {
	raw := routeHeader + "eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\neth0 0000000A 00000000 0001 0 0 0 0000FFFF 0 0 0\n"
	p, e := parseMainIPv4Routes(raw)
	if e != nil || !reflect.DeepEqual(p, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}) {
		t.Fatal(p, e)
	}
	for _, bad := range []string{"", routeHeader + "eth0 0000000A 00000000 0001 0 0 0 00FF00FF 0 0 0", routeHeader + "eth0 0100000A 00000000 0001 0 0 0 0000FFFF 0 0 0"} {
		if _, e := parseMainIPv4Routes(bad); e == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
func TestLocalAddressOverlapAndChange(t *testing.T) {
	o := localIPv4Observation{"net:[123]", []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}}
	for _, x := range []struct {
		cidr string
		want bool
	}{{"10.0.1.0/28", true}, {"10.99.0.0/28", false}} {
		got, e := checkLocalAddressOverlap(context.Background(), netip.MustParsePrefix(x.cidr), func(context.Context) (localIPv4Observation, error) { return o, nil })
		if e != nil || got != x.want {
			t.Fatal(got, e)
		}
	}
	calls := 0
	if _, e := checkLocalAddressOverlap(context.Background(), netip.MustParsePrefix("10.99.0.0/28"), func(context.Context) (localIPv4Observation, error) {
		calls++
		if calls == 2 {
			return localIPv4Observation{"net:[124]", o.prefixes}, nil
		}
		return o, nil
	}); e == nil {
		t.Fatal("changed namespace accepted")
	}
}
