package stack

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policyFixture(t *testing.T) (Spec, networkDeclaration) {
	t.Helper()
	api := minimalService("api")
	api["dependsOn"] = []string{"db"}
	api["replicas"] = 2
	db := minimalService("db")
	db["replicas"] = 3
	s, e := Parse(fixture(api, db, minimalService("worker")))
	if e != nil {
		t.Fatal(e)
	}
	p, e := DryRun(s)
	if e != nil {
		t.Fatal(e)
	}
	return s, networkDeclaration{APIVersion: APIVersion, Kind: NetworkPolicyKind, StackSHA256: p.SpecSHA256, Rules: []NetworkRule{}}
}
func pinnedPolicy(t *testing.T, d networkDeclaration) ([]byte, string) {
	t.Helper()
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	return raw, fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}
func TestNetworkReviewExplicitDefaultDeny(t *testing.T) {
	s, d := policyFixture(t)
	raw, pin := pinnedPolicy(t, d)
	r, e := ReviewNetwork(s, raw, pin)
	if e != nil || !r.ReadOnly || !r.ProposedDefaultDeny || len(r.Rules) != 0 || r.ProposedReplicaPortPairs != 0 || r.NetworkEnforced || r.ExternalAccessAuthorized || r.MIPSAuthorizationVerified || r.DeploymentAuthorized {
		t.Fatal(r, e)
	}
	d.Rules = []NetworkRule{{"worker", "db", "tcp", 5432}, {"api", "db", "tcp", 5432}}
	raw, pin = pinnedPolicy(t, d)
	r, e = ReviewNetwork(s, raw, pin)
	if e != nil || r.ProposedReplicaPortPairs != 9 || len(r.Rules) != 2 || r.Rules[0].From != "api" || r.Rules[1].From != "worker" {
		t.Fatal(r, e)
	}
	if _, e = ReviewNetwork(s, raw, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong policy pin admitted")
	}
	d.StackSHA256 = "sha256:" + strings.Repeat("0", 64)
	raw, pin = pinnedPolicy(t, d)
	if _, e = ReviewNetwork(s, raw, pin); e == nil {
		t.Fatal("wrong stack pin admitted")
	}
}
func TestNetworkReviewRejectsUnsafeRules(t *testing.T) {
	s, d := policyFixture(t)
	for _, r := range []NetworkRule{{"api", "internet", "tcp", 443}, {"api", "api", "tcp", 5432}, {"api", "db", "udp", 5432}, {"api", "db", "tcp", 22}, {"api", "db", "tcp", 65536}, {"*", "db", "tcp", 5432}} {
		d.Rules = []NetworkRule{r}
		raw, pin := pinnedPolicy(t, d)
		if _, e := ReviewNetwork(s, raw, pin); e == nil {
			t.Fatal("unsafe rule admitted", r)
		}
	}
	r := NetworkRule{"api", "db", "tcp", 5432}
	d.Rules = []NetworkRule{r, r}
	raw, pin := pinnedPolicy(t, d)
	if _, e := ReviewNetwork(s, raw, pin); e == nil {
		t.Fatal("duplicate admitted")
	}
	d.Rules = nil
	raw, pin = pinnedPolicy(t, d)
	if _, e := ReviewNetwork(s, raw, pin); e == nil {
		t.Fatal("null rule list admitted")
	}
	d.Rules = []NetworkRule{r}
	raw, _ = pinnedPolicy(t, d)
	raw = append(raw[:len(raw)-1], []byte(`,"hostPort":5432}`)...)
	if _, e := ReviewNetwork(s, raw, fmt.Sprintf("sha256:%x", sha256.Sum256(raw))); e == nil {
		t.Fatal("host port admitted")
	}
}
func TestNetworkReviewPrivateFile(t *testing.T) {
	s, d := policyFixture(t)
	raw, pin := pinnedPolicy(t, d)
	dir := t.TempDir()
	name := filepath.Join(dir, "policy.json")
	if e := os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadNetworkReview(s, name, pin); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(name, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadNetworkReview(s, name, pin); e == nil {
		t.Fatal("public policy admitted")
	}
	if e := os.Chmod(name, 0600); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir, "alias")
	if e := os.Symlink(name, alias); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadNetworkReview(s, alias, pin); e == nil {
		t.Fatal("symlink admitted")
	}
}
