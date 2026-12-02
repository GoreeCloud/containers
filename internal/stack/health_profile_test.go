package stack

import (
	"context"
	"encoding/json"
	"github.com/GoreeCloud/containers/internal/bundle"
	"strings"
	"testing"
)

func TestHealthProfilePinsAndPolicy(t *testing.T) {
	base := minimalService("web")
	old, e := Parse(fixture(base))
	if e != nil {
		t.Fatal(e)
	}
	p, e := PlanInstances(old)
	if e != nil {
		t.Fatal(e)
	}
	if p.StartWaves[0].Instances[0].HTTPHealth != nil {
		t.Fatal("default gained health profile")
	}
	base["httpHealth"] = map[string]any{"port": 15432, "path": "/ready", "bodySHA256": "sha256:" + strings.Repeat("b", 64), "timeoutMS": 2000}
	next, e := Parse(fixture(base))
	if e != nil {
		t.Fatal(e)
	}
	q, e := PlanInstances(next)
	if e != nil || q.PlanSHA256 == p.PlanSHA256 || q.StartWaves[0].Instances[0].HTTPHealth == nil {
		t.Fatal(q, e)
	}
	r, e := ReviewPreflight(old, next, p.SpecSHA256, ResourceBudget{CPUMilli: 8000, MemoryBytes: 1 << 30, MaxInstances: 32})
	if e != nil || r.HealthProfileChangeCount != 1 || !r.GoreeCloudIdentityReviewRequired || !r.GoreeShieldReviewRequired || !r.WardveilReviewRequired || r.MIPSAuthorizationVerified || r.DeploymentAuthorized {
		t.Fatal(r, e)
	}
	id := p.StartWaves[0].Instances[0].ID
	if _, e = ReviewLocalHealth(context.Background(), old, "/nonexistent", "", "/usr/bin/runc", id, ""); e == nil {
		t.Fatal("unadmitted profile")
	}
	if _, e = ReviewLocalHealth(context.Background(), next, "/nonexistent", "", "/usr/bin/runc", "foreign", ""); e == nil {
		t.Fatal("foreign instance")
	}
	for _, tc := range []struct {
		k string
		v any
	}{{"port", 80}, {"port", 65536}, {"path", "http://example.com"}, {"path", "/a//b"}, {"bodySHA256", "invalid"}, {"timeoutMS", 0}, {"timeoutMS", 5001}, {"host", "localhost"}} {
		fresh := map[string]any{"port": 15432, "path": "/ready", "bodySHA256": "sha256:" + strings.Repeat("b", 64), "timeoutMS": 2000}
		fresh[tc.k] = tc.v
		base["httpHealth"] = fresh
		if _, e = Parse(fixture(base)); e == nil {
			t.Fatal("invalid health admitted", tc.k)
		}
	}
}

func TestHTTPProfileDoesNotAdmitOutboundConnect(t *testing.T) {
	s, p := exerciseSpec(t)
	i := p.StartWaves[0].Instances[0]
	// This tests the extra exercise policy independently of the existing
	// validated bundle baseline.
	b := &bundle.Spec{Process: &bundle.Process{Args: []string{"/bin/probe"}, Env: []string{"PATH=/bin"}, Cwd: "/"}, Linux: &bundle.Linux{}}
	if e := json.Unmarshal([]byte(`{"cpu":{"quota":50000,"period":100000},"memory":{"limit":33554432},"pids":{"limit":32}}`), &b.Linux.Resources); e != nil {
		t.Fatal(e)
	}
	b.Linux.Resources.CPU.Quota = i.CPUMilli * 100
	b.Linux.Resources.Memory.Limit = i.MemoryBytes
	b.Linux.UIDMappings = []bundle.IDMap{{ContainerID: 1000, HostID: 100000, Size: 1}}
	b.Linux.GIDMappings = []bundle.IDMap{{ContainerID: 1000, HostID: 100000, Size: 1}}
	b.Linux.Seccomp = &bundle.Seccomp{DefaultAction: "SCMP_ACT_ERRNO", Architectures: []string{"SCMP_ARCH_X86_64"}, Syscalls: []json.RawMessage{json.RawMessage(`{"names":["socket","bind","listen","accept4"],"action":"SCMP_ACT_ALLOW"}`)}}
	if _, _, e := checkExerciseBundle(b, i); e == nil {
		t.Fatal("default socket policy widened")
	}
	s.Services[0].HTTPHealth = &HTTPHealth{Port: 15432, Path: "/ready", BodySHA256: "sha256:" + strings.Repeat("a", 64), TimeoutMS: 1000}
	p, e := PlanInstances(s)
	if e != nil {
		t.Fatal(e)
	}
	i = p.StartWaves[0].Instances[0]
	if _, _, e = checkExerciseBundle(b, i); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"connect", "sendto", "socketpair", "clone", "setns", "mount"} {
		b.Linux.Seccomp.Syscalls = append(b.Linux.Seccomp.Syscalls, json.RawMessage(`{"names":["`+name+`"],"action":"SCMP_ACT_ALLOW"}`))
		if _, _, e = checkExerciseBundle(b, i); e == nil {
			t.Fatal("unsafe syscall admitted", name)
		}
		b.Linux.Seccomp.Syscalls = b.Linux.Seccomp.Syscalls[:1]
	}
}
