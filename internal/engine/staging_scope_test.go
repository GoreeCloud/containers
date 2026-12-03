package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStagingScopePaths(t *testing.T) {
	const scope = "user.slice/user-1001.slice/user@1001.service/app.slice/gc-containers-canary-test-1.scope"
	p, e := stagingParent("0::/" + scope + "/launcher\n")
	if e != nil || p != scope {
		t.Fatal(p, e)
	}
	for _, raw := range []string{"0::/" + scope, "0::/" + scope + "/launcher/child", "0::/user.slice/launcher", "0::/" + scope + "/../launcher", "0::/" + scope + "/launcher\n1:cpu:/x"} {
		if _, e = stagingParent(raw); e == nil {
			t.Fatal("accepted invalid launcher")
		}
	}
	for _, tc := range []struct {
		path string
		ok   bool
	}{{scope + "/worker", true}, {scope + "/nested/worker", true}, {scope + "-other/worker", false}, {scope + "/launcher/worker", false}, {"user.slice/worker", false}, {scope + "/../worker", false}} {
		_, e = stagingGuestPath("0::/"+tc.path, "worker", scope)
		if (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
	}
}
func TestStagingScopeOption(t *testing.T) {
	t.Setenv("GC_REQUIRE_STAGING_SCOPE", "bad")
	if _, e := stagingGuardEnabled(); e == nil {
		t.Fatal("invalid option accepted")
	}
	t.Setenv("GC_REQUIRE_STAGING_SCOPE", "1")
	if yes, e := stagingGuardEnabled(); e != nil || !yes {
		t.Fatal(yes, e)
	}
	c, cancel := context.WithCancel(context.Background())
	cancel()
	if e := verifyStagingScope(c, nil); e == nil {
		t.Fatal("cancel ignored")
	}
}

func TestStagingBudgetBounds(t *testing.T) {
	dir := t.TempDir()
	values := map[string]string{"cgroup.subtree_control": "cpu memory pids\n", "cpu.max": "200000 100000\n", "memory.max": "536870912\n", "pids.max": "128\n"}
	write := func(k, v string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, k), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for k, v := range values {
		write(k, v)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	before, e := stagingBudget(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ k, v string }{{"cpu.max", "max 100000"}, {"cpu.max", "200001 100000"}, {"cpu.max", "100000 200000"}, {"memory.max", "max"}, {"memory.max", "536870913"}, {"pids.max", "129"}, {"pids.max", "0"}, {"cgroup.subtree_control", "cpu memory"}} {
		write(tc.k, tc.v)
		if _, e = stagingBudget(root); e == nil {
			t.Fatal("invalid budget accepted", tc)
		}
		write(tc.k, values[tc.k])
	}
	write("pids.max", "127")
	after, e := stagingBudget(root)
	if e != nil || before == after {
		t.Fatal("budget change not observable", e)
	}
}

func TestManagedStagingServicePath(t *testing.T) {
	const base = "user.slice/user-1001.slice/user@1001.service/app.slice/"
	good := base + "gc-containers-canary-managed-fixture.service"
	p, e := stagingParent("0::/" + good + "/launcher\n")
	if e != nil || p != good {
		t.Fatal(p, e)
	}
	for _, bad := range []string{base + "gc-containers-canary-fixture.service", base + "production.service", good + "/child"} {
		if _, e = stagingParent("0::/" + bad + "/launcher\n"); e == nil {
			t.Fatal("foreign unit accepted")
		}
	}
	t.Setenv("GC_REQUIRE_STAGING_SCOPE", "")
	if e = VerifyManagedStaging(context.Background()); e == nil {
		t.Fatal("missing guard accepted")
	}
}
