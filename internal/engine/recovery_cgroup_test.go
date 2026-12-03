package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStopCgroupEvidence(t *testing.T) {
	for _, mode := range []string{"empty", "removed", "populated", "members", "duplicate", "missing", "replaced", "parent-replaced", "threaded"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			parent := filepath.Join(dir, "scope")
			leaf := filepath.Join(parent, "worker")
			if e := os.MkdirAll(leaf, 0700); e != nil {
				t.Fatal(e)
			}
			write := func(name, value string) {
				t.Helper()
				if e := os.WriteFile(filepath.Join(leaf, name), []byte(value), 0600); e != nil {
					t.Fatal(e)
				}
			}
			write("cgroup.type", "domain\n")
			write("cgroup.events", "populated 0\nfrozen 0\n")
			write("cgroup.procs", "")
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			v, e := captureGroupIdentity(root, "scope/worker", "worker")
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "removed":
				if e = os.Rename(leaf, filepath.Join(parent, "retired")); e != nil {
					t.Fatal(e)
				}
			case "populated":
				write("cgroup.events", "populated 1\n")
			case "members":
				write("cgroup.procs", "12\n")
			case "duplicate":
				write("cgroup.events", "populated 1\npopulated 0\n")
			case "missing":
				if e = os.Remove(filepath.Join(leaf, "cgroup.events")); e != nil {
					t.Fatal(e)
				}
			case "replaced":
				if e = os.Rename(leaf, filepath.Join(parent, "old")); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(leaf, 0700); e != nil {
					t.Fatal(e)
				}
			case "parent-replaced":
				if e = os.Rename(parent, filepath.Join(dir, "old")); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(parent, 0700); e != nil {
					t.Fatal(e)
				}
			case "threaded":
				write("cgroup.type", "threaded\n")
			}
			got, e := reviewStopGroup(root, "worker", v)
			if mode == "empty" {
				if e != nil || got != groupEmpty {
					t.Fatal(got, e)
				}
			} else if mode == "removed" {
				if e != nil || got != groupPathAbsent {
					t.Fatal(got, e)
				}
			} else if e == nil || got != groupUnknown {
				t.Fatal("unsafe evidence accepted", got, e)
			}
		})
	}
}
func TestKernelCgroupObservation(t *testing.T) {
	root, e := kernelCgroupRoot()
	if e != nil {
		t.Skip("cgroup v2 unavailable")
	}
	defer root.Close()
	self, e := os.OpenRoot("/proc/self")
	if e != nil {
		t.Fatal(e)
	}
	defer self.Close()
	raw, e := boundedKernelRead(self, "cgroup")
	if e != nil {
		t.Fatal(e)
	}
	p, e := unifiedMembership(raw)
	if e != nil || p == "." || filepath.Dir(p) == "." {
		t.Skip("nonprivate cgroup")
	}
	id := filepath.Base(p)
	v, e := captureGroupIdentity(root, p, id)
	if e != nil {
		t.Skip("current cgroup is outside fixture naming contract")
	}
	if got, e := reviewStopGroup(root, id, v); e == nil || got != groupUnknown {
		t.Fatal("occupied current kernel cgroup accepted", got, e)
	}
}

func TestEmptyGroupEventsStrict(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        bool
	}{
		{"kernel", "populated 0\nfrozen 0\n", true},
		{"frozen", "populated 0\nfrozen 1\n", true},
		{"future-counter", "populated 0\nnew_counter2 42\n", true},
		{"missing", "frozen 0\n", false},
		{"occupied", "populated 1\nfrozen 0\n", false},
		{"duplicate", "populated 1\npopulated 0\n", false},
		{"bad-frozen", "populated 0\nfrozen 2\n", false},
		{"bad-counter", "populated 0\nfuture nonsense\n", false},
		{"negative-counter", "populated 0\nfuture -1\n", false},
		{"signed-counter", "populated 0\nfuture +1\n", false},
		{"overflow", "populated 0\nfuture 18446744073709551616\n", false},
		{"bad-key", "populated 0\n!future 0\n", false},
		{"noncanonical-flag", "populated 00\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := emptyGroupEvents(tc.input); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
