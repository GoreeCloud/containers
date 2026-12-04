package stack

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func dnsFixture(t *testing.T) (Spec, string, string, string, string, DNSAddressPlan, ServiceDiscoveryPlan) {
	t.Helper()
	s, d := policyFixture(t)
	d.Rules = []NetworkRule{{"api", "db", "tcp", 5432}, {"api", "db", "tcp", 8080}}
	raw, pin := pinnedPolicy(t, d)
	f := filepath.Join(t.TempDir(), "policy.json")
	if e := os.WriteFile(f, raw, 0600); e != nil {
		t.Fatal(e)
	}
	n, e := CompileNetworkPlan(s, f, pin)
	if e != nil {
		t.Fatal(e)
	}
	v, e := CompileServiceDiscovery(s, f, pin, n.NetworkPlanSHA256)
	if e != nil {
		t.Fatal(e)
	}
	p, e := CompileDNSAddressPlan(s, f, pin, n.NetworkPlanSHA256, v.DiscoverySHA256, "10.99.0.0/28")
	if e != nil {
		t.Fatal(e)
	}
	return s, f, pin, n.NetworkPlanSHA256, v.DiscoverySHA256, p, v
}
func dnsQuestion(name string, typ byte) []byte {
	b := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, []byte(l)...)
	}
	return append(b, 0, 0, typ, 0, 1)
}
func TestDNSAddressPlanPinnedAndBounded(t *testing.T) {
	s, f, pin, n, d, p, _ := dnsFixture(t)
	x, e := CompileDNSAddressPlan(s, f, pin, n, d, p.CIDR)
	if e != nil || !reflect.DeepEqual(x, p) || len(p.Addresses) != 6 || p.DNSConfigured || p.HostOverlapVerified {
		t.Fatal(x, e)
	}
	for _, cidr := range []string{"192.0.2.0/28", "10.0.0.1/28", "10.0.0.0/16", "127.0.0.0/28", "fd00::/64", "10.0.0.0/29"} {
		if _, e := CompileDNSAddressPlan(s, f, pin, n, d, cidr); e == nil {
			t.Fatal("invalid CIDR", cidr)
		}
	}
	if _, e := CompileDNSAddressPlan(s, f, pin, n, pin, p.CIDR); e == nil {
		t.Fatal("wrong discovery pin")
	}
}
func TestDNSWirePolicyIsolation(t *testing.T) {
	s, f, pin, n, d, p, v := dnsFixture(t)
	caller := v.Entries[0].ClientInstance
	q := dnsQuestion("DB.gc.internal", 1)
	r, e := ResolveDNSPreview(s, f, pin, n, d, p.CIDR, p.AddressPlanSHA256, caller, hex.EncodeToString(q))
	if e != nil || r.Answers != 3 || r.RCode != 0 || r.CallerAuthenticated || r.DNSConfigured || r.NetworkEnforced {
		t.Fatal(r, e)
	}
	b, e := hex.DecodeString(r.ResponseHex)
	if e != nil || len(b) != len(q)+48 || binary.BigEndian.Uint16(b[:2]) != 0x1234 || binary.BigEndian.Uint16(b[6:8]) != 3 {
		t.Fatal(b, e)
	}
	allowed := map[[4]byte]bool{}
	for _, target := range v.Entries[0].TargetInstances {
		for _, a := range p.Addresses {
			if a.Instance == target {
				allowed[netip.MustParseAddr(a.IPv4).As4()] = true
			}
		}
	}
	for off := len(q); off < len(b); off += 16 {
		var ip [4]byte
		copy(ip[:], b[off+12:off+16])
		if !allowed[ip] {
			t.Fatal("foreign address", ip)
		}
	}
	r, e = resolveDNSQuery(p, v, caller, dnsQuestion("db.gc.internal", 28))
	if e != nil || r.RCode != 0 || r.Answers != 0 {
		t.Fatal(r, e)
	}
	r, e = resolveDNSQuery(p, v, caller, dnsQuestion("worker.gc.internal", 1))
	if e != nil || r.RCode != 3 || r.Answers != 0 {
		t.Fatal(r, e)
	}
	r, e = resolveDNSQuery(p, v, caller, dnsQuestion("example.org", 1))
	if e != nil || r.RCode != 5 || r.Answers != 0 {
		t.Fatal(r, e)
	}
	if _, e = resolveDNSQuery(p, v, "unknown", q); e == nil {
		t.Fatal("unknown caller")
	}
	if _, e = ResolveDNSPreview(s, f, pin, n, d, p.CIDR, pin, caller, hex.EncodeToString(q)); e == nil {
		t.Fatal("wrong address plan pin")
	}
}
func TestDNSMalformedQuestions(t *testing.T) {
	_, _, _, _, _, p, v := dnsFixture(t)
	caller := v.Entries[0].ClientInstance
	good := dnsQuestion("db.gc.internal", 1)
	for _, q := range [][]byte{nil, good[:14], append(append([]byte{}, good...), 0), dnsQuestion("db.gc.internal", 255), append(append([]byte{}, good[:12]...), 0xc0, 0x0c, 0, 1, 0, 1)} {
		if _, e := resolveDNSQuery(p, v, caller, q); e == nil {
			t.Fatal("invalid query accepted")
		}
	}
}
