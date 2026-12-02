package stack

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPolicyScopedDiscovery(t *testing.T) {
	s, d := policyFixture(t)
	d.Rules = []NetworkRule{{"api", "db", "tcp", 5432}}
	raw, pin := pinnedPolicy(t, d)
	f := filepath.Join(t.TempDir(), "policy.json")
	if e := os.WriteFile(f, raw, 0600); e != nil {
		t.Fatal(e)
	}
	n, e := CompileNetworkPlan(s, f, pin)
	if e != nil {
		t.Fatal(e)
	}
	r, e := CompileServiceDiscovery(s, f, pin, n.NetworkPlanSHA256)
	if e != nil || !r.ReadOnly || r.NetworkEnforced || r.DNSConfigured || r.DeploymentAuthorized || len(r.Entries) != 2 {
		t.Fatal(r, e)
	}
	for _, entry := range r.Entries {
		if entry.Service != "db" || entry.Port != 5432 || len(entry.TargetInstances) != 3 {
			t.Fatal(entry)
		}
	}
	again, e := CompileServiceDiscovery(s, f, pin, n.NetworkPlanSHA256)
	if e != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("nondeterministic", e)
	}
	if _, e = CompileServiceDiscovery(s, f, pin, pin); e == nil {
		t.Fatal("wrong network pin")
	}
}
