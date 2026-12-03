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
