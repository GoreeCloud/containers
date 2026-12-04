package stack

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestInstanceNetworkPlanExactDirectedExpansion(t *testing.T) {
	s, d := policyFixture(t)
	d.Rules = []NetworkRule{{"api", "db", "tcp", 5432}}
	raw, pin := pinnedPolicy(t, d)
	name := filepath.Join(t.TempDir(), "policy.json")
	if e := os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	p, e := CompileNetworkPlan(s, name, pin)
	if e != nil || !p.ReadOnly || !p.ProposedDefaultDeny || p.NetworkEnforced || p.RuntimeBindingsVerified || p.MIPSAuthorizationVerified || p.DeploymentAuthorized || len(p.Instances) != 6 || len(p.Connections) != 6 {
		t.Fatal(p, e)
	}
	expected := map[InstanceConnection]bool{}
	for a := 1; a <= 2; a++ {
		for b := 1; b <= 3; b++ {
			expected[InstanceConnection{instanceID(s.Metadata.Name, "api", a), instanceID(s.Metadata.Name, "db", b), "tcp", 5432}] = true
		}
	}
	for _, c := range p.Connections {
		if !expected[c] {
			t.Fatal("unexpected implicit connection", c)
		}
		delete(expected, c)
	}
	if len(expected) != 0 {
		t.Fatal("missing exact connection")
	}
	again, e := CompileNetworkPlan(s, name, pin)
	if e != nil || !reflect.DeepEqual(p, again) {
		t.Fatal("nondeterministic plan", e)
	}
	d.Rules = []NetworkRule{}
	raw, pin = pinnedPolicy(t, d)
	if e = os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	empty, e := CompileNetworkPlan(s, name, pin)
	if e != nil || len(empty.Connections) != 0 || len(empty.Instances) != 6 || empty.NetworkPlanSHA256 == p.NetworkPlanSHA256 {
		t.Fatal(empty, e)
	}
}
