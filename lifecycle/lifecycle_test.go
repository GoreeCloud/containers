package lifecycle

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/pkg/namespaces"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/GoreeCloud/containers/internet"
	"github.com/GoreeCloud/containers/network"
	"github.com/GoreeCloud/containers/workload"
)

func TestProcess(t *testing.T) {
	img := ocispec.ImageConfig{Entrypoint: []string{"/app"}, Cmd: []string{"serve"}}
	for name, c := range map[string]struct {
		w    workload.Workload
		c    ocispec.ImageConfig
		want []string
	}{
		"image only":                {workload.Workload{}, img, []string{"/app", "serve"}},
		"args replace cmd":          {workload.Workload{Args: []string{"-v"}}, img, []string{"/app", "-v"}},
		"empty args drop cmd":       {workload.Workload{Args: []string{}}, img, []string{"/app"}},
		"command drops both":        {workload.Workload{Command: []string{"/sh"}}, img, []string{"/sh"}},
		"command with args":         {workload.Workload{Command: []string{"/sh"}, Args: []string{"-c"}}, img, []string{"/sh", "-c"}},
		"cmd without an entrypoint": {workload.Workload{}, ocispec.ImageConfig{Cmd: []string{"/x"}}, []string{"/x"}},
	} {
		if got := process(c.w, c.c); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The image's own list must not be changed by appending to it.
	e := append(make([]string, 0, 8), "/app")
	process(workload.Workload{Args: []string{"a"}}, ocispec.ImageConfig{Entrypoint: e})
	if e[:2][1] == "a" {
		t.Error("the image's entrypoint was written to")
	}
}

func TestEnvironment(t *testing.T) {
	got := environment([]string{"PATH=/bin", "A=image", "broken"}, map[string]string{"A": "file", "B": "a=b"})
	if want := []string{"A=file", "B=a=b", "PATH=/bin"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := environment(nil, nil); len(got) != 1 || !strings.HasPrefix(got[0], "PATH=/usr/local") {
		t.Fatalf("%q", got)
	}
}

func TestSpecIsConfined(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), Namespace)
	w := workload.Workload{Name: "web", MemoryBytes: 64 << 20, Pids: 20, MilliCPU: 250}
	at := func(name string) string { return "/volumes/" + name + "/data" }
	s, err := spec(ctx, Plan{Workload: w, Process: []string{"/app"}, uid: 1000, gid: 1000}, at, "/etc-of-it", "/net", "/run/out.sock")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Root.Readonly || !s.Process.NoNewPrivileges || s.Linux.Seccomp == nil || s.Process.User.UID != 1000 || s.Process.Cwd != "/" {
		t.Errorf("not confined: %+v %+v", s.Root, s.Process)
	}
	r := s.Linux.Resources
	if *r.Memory.Limit != 64<<20 || *r.Memory.Swap != 64<<20 || *r.Pids.Limit != 20 || *r.CPU.Quota != 25000 || *r.CPU.Period != 100000 {
		t.Errorf("limits: %+v", r)
	}
	for _, c := range s.Process.Capabilities.Bounding {
		if slices.Contains([]string{"CAP_SYS_ADMIN", "CAP_NET_RAW", "CAP_MKNOD", "CAP_NET_ADMIN", "CAP_SYS_PTRACE"}, c) {
			t.Errorf("has %s", c)
		}
	}
	kinds := map[string]bool{}
	for _, n := range s.Linux.Namespaces {
		kinds[string(n.Type)] = n.Path == ""
	}
	for _, k := range []string{"pid", "ipc", "uts", "mount", "network", "cgroup"} {
		if !kinds[k] {
			t.Errorf("shares the %s namespace", k)
		}
	}
	for _, m := range s.Mounts {
		if m.Type == "bind" && strings.HasPrefix(m.Source, "/volumes/") {
			t.Errorf("mounts %s from outside", m.Source)
		}
	}
	w.WritableRoot = true
	w.Volumes = []workload.Volume{{Name: "a", Path: "/a"}, {Name: "b", Path: "/b", ReadOnly: true}}
	if s, err = spec(ctx, Plan{Workload: w, Process: []string{"/app"}}, at, "/etc-of-it", "/net", "/run/out.sock"); err != nil || s.Root.Readonly {
		t.Error("writableRoot was ignored", err)
	}
	files := func(s *specs.Spec) string {
		var out []string
		for _, m := range s.Mounts {
			if strings.HasPrefix(m.Source, "/etc-of-it/") {
				if !slices.Contains(m.Options, "ro") {
					t.Errorf("%s can be changed by the container", m.Destination)
				}
				out = append(out, m.Destination)
			}
		}
		return strings.Join(out, " ")
	}
	if got := files(s); got != "/etc/hosts" {
		t.Errorf("settings files without a network: %s", got)
	}
	if s.Hooks != nil || len(s.Annotations) != 0 {
		t.Error("a container without a network is told to join one")
	}
	w.Network = "web"
	a, err := network.Parse("10.88.0.2/24")
	if err != nil {
		t.Fatal(err)
	}
	joined, err := spec(ctx, Plan{Workload: w, Process: []string{"/app"}, address: a}, at, "/etc-of-it", "/net", "/run/out.sock")
	if err != nil || joined.Annotations[network.Annotation] != "10.88.0.2/24" || len(joined.Hooks.CreateRuntime) != 1 || joined.Hooks.CreateRuntime[0].Path != "/net" {
		t.Errorf("network: %+v %v", joined, err)
	} else if got := files(joined); got != "/etc/hosts /etc/resolv.conf" {
		t.Errorf("settings files on a network: %s", got)
	}
	out, err := spec(ctx, Plan{Workload: workload.Workload{Name: "web", MemoryBytes: 64 << 20, Pids: 20, Internet: true}, Process: []string{"/app"}}, at, "/etc-of-it", "/net", "/run/out.sock")
	if err != nil || len(out.Annotations) != 1 || out.Annotations[internet.Annotation] == "" || !slices.Equal(out.Hooks.CreateRuntime[0].Args, []string{"/net", "/run/out.sock"}) {
		t.Errorf("internet: %+v %v", out, err)
	} else if got := files(out); got != "/etc/hosts /etc/resolv.conf" {
		t.Errorf("settings files with internet: %s", got)
	}
	if got := etcFiles(workload.Workload{Network: "web", Volumes: []workload.Volume{{Name: "a", Path: "/etc"}}}); len(got) != 0 {
		t.Errorf("a volume at /etc is written over with %v", got)
	}
	var got []string
	for _, m := range s.Mounts {
		if m.Type == "bind" && strings.HasPrefix(m.Source, "/volumes/") {
			got = append(got, m.Source+" "+m.Destination+" "+strings.Join(m.Options, ","))
		}
	}
	if want := []string{"/volumes/a/data /a bind,nosuid,nodev,private,rw", "/volumes/b/data /b bind,nosuid,nodev,private,ro"}; !slices.Equal(got, want) {
		t.Errorf("volumes: %q", got)
	}
}
