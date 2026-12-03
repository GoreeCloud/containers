package stack

import (
	"encoding/hex"
	"reflect"
	"testing"
)

func TestRelayPolicyAliasesAndDefaultDeny(t *testing.T) {
	s, f, pin, n, d, _, v := dnsFixture(t)
	p, e := CompileRelayPlan(s, f, pin, n, d)
	if e != nil || len(p.Routes) != 12 || !p.ReadOnly || p.TransportConfigured || p.DNSConfigured || p.CallerAuthenticated {
		t.Fatal(p, e)
	}
	q, e := CompileRelayPlan(s, f, pin, n, d)
	if e != nil || !reflect.DeepEqual(p, q) {
		t.Fatal("nondeterministic relay plan", e)
	}
	r := p.Routes[0]
	if got, e := SelectRelayRoute(s, f, pin, n, d, p.RelayPlanSHA256, r.ClientInstance, r.TargetInstance, r.Port); e != nil || got != r {
		t.Fatal(got, e)
	}
	for _, bad := range []struct {
		a, b string
		port int
	}{{r.TargetInstance, r.ClientInstance, r.Port}, {r.ClientInstance, r.TargetInstance, 80}, {r.ClientInstance, r.ClientInstance, r.Port}} {
		if _, e := SelectRelayRoute(s, f, pin, n, d, p.RelayPlanSHA256, bad.a, bad.b, bad.port); e == nil {
			t.Fatal("unadmitted route")
		}
	}
	if _, e := SelectRelayRoute(s, f, pin, n, d, pin, r.ClientInstance, r.TargetInstance, r.Port); e == nil {
		t.Fatal("wrong pin")
	}
	for _, x := range []struct {
		name          string
		code, answers int
	}{{"db.gc.internal", 0, 3}, {"worker.gc.internal", 3, 0}, {"example.org", 5, 0}} {
		obs, e := ResolveRelayDNSPreview(s, f, pin, n, d, p.RelayPlanSHA256, v.Entries[0].ClientInstance, hex.EncodeToString(dnsQuestion(x.name, 1)))
		if e != nil || obs.RCode != x.code || obs.Answers != x.answers || obs.DNSConfigured || obs.CallerAuthenticated {
			t.Fatal(obs, e)
		}
		raw, _ := hex.DecodeString(obs.ResponseHex)
		if x.answers > 0 {
			for off := len(dnsQuestion(x.name, 1)); off < len(raw); off += 16 {
				if raw[off+12] != 127 || raw[off+13] != 77 {
					t.Fatal("wrong DNS alias")
				}
			}
		}
	}
}
