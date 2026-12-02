package engine

import (
	"context"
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
