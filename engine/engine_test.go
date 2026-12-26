package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fake is a computer on which everything is ready.
func fake(t *testing.T) (system, func(path, body string)) {
	t.Helper()
	root := t.TempDir()
	write := func(p, body string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/proc/self/status", "Name:\tx\nNoNewPrivs:\t0\nSeccomp:\t0\n")
	write("/proc/sys/user/max_user_namespaces", "100\n")
	write("/etc/subuid", "other:100000:65536\nana:165536:65536\n")
	write("/etc/subgid", "1000:165536:65536\n")
	write("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers", "cpu io memory pids\n")
	write("/run/user/1000/systemd/private", "")
	write("/var/lib/systemd/linger/ana", "")
	return system{
		root: root, uid: 1000, name: "ana", goos: "linux/amd64", runtime: "/run/user/1000",
		lookPath: func(s string) (string, error) { return "/usr/bin/" + s, nil },
		isCgroup: func(string) bool { return true },
	}, write
}

func TestReadyComputer(t *testing.T) {
	s, _ := fake(t)
	for _, c := range s.checks() {
		if !c.OK {
			t.Errorf("%s: %s", c.Name, c.Detail)
		}
	}
}

func TestEachObstacleIsNamed(t *testing.T) {
	for _, c := range []struct {
		name, check string
		change      func(*system, func(string, string))
	}{
		{"arm", "platform", func(s *system, _ func(string, string)) { s.goos = "linux/arm64" }},
		{"root", "ordinary user", func(s *system, _ func(string, string)) { s.uid = 0 }},
		{"hardened service", "session limits", func(_ *system, w func(string, string)) { w("/proc/self/status", "NoNewPrivs:\t1\n") }},
		{"no helper", "user ID helpers", func(s *system, _ func(string, string)) {
			s.lookPath = func(string) (string, error) { return "", errors.New("missing") }
		}},
		{"no range", "user ID range", func(_ *system, w func(string, string)) { w("/etc/subuid", "other:100000:65536\n") }},
		{"small range", "user ID range", func(_ *system, w func(string, string)) { w("/etc/subgid", "ana:100000:1000\n") }},
		{"turned off", "user namespaces", func(_ *system, w func(string, string)) { w("/proc/sys/kernel/unprivileged_userns_clone", "0\n") }},
		{"AppArmor", "user namespaces", func(_ *system, w func(string, string)) {
			w("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "1\n")
		}},
		{"old cgroups", "resource limits", func(s *system, _ func(string, string)) { s.isCgroup = func(string) bool { return false } }},
		{"no memory limit", "resource limits", func(s *system, w func(string, string)) { w(s.userSlice()+"/cgroup.controllers", "cpu pids") }},
		{"no session", "user session", func(s *system, _ func(string, string)) { s.runtime = "/run/user/7" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, write := fake(t)
			c.change(&s, write)
			cs := s.checks()
			if Ready(cs) {
				t.Fatal("reported ready")
			}
			for _, x := range cs {
				if x.Name == c.check {
					if x.OK || x.Detail == "" || x.Fix == "" {
						t.Fatalf("not explained: %+v", x)
					}
					return
				}
			}
			t.Fatalf("no check named %s", c.check)
		})
	}
}

func TestLogoutIsOnlyANote(t *testing.T) {
	s, _ := fake(t)
	os.Remove(filepath.Join(s.root, "/var/lib/systemd/linger/ana"))
	if cs := s.checks(); !Ready(cs) || cs[len(cs)-1].OK {
		t.Fatalf("%+v", cs[len(cs)-1])
	}
}

func TestPrepareRefusesSharedDirectories(t *testing.T) {
	base := t.TempDir()
	p := Paths{Runtime: filepath.Join(base, "run"), Data: filepath.Join(base, "data")}
	if err := p.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p.Runtime, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(); err == nil {
		t.Fatal("accepted a directory the group can enter")
	} else if !strings.Contains(err.Error(), "chmod go-rwx '"+p.Runtime+"'") {
		t.Fatalf("no usable fix in %q", err)
	}
	os.Remove(p.Runtime)
	if err := os.Symlink(p.Data, p.Runtime); err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(); err == nil {
		t.Fatal("accepted a symlink")
	}
}

func TestEngineProgramsMustBeTrustworthy(t *testing.T) {
	bin := t.TempDir()
	p := Paths{Bin: bin}
	for _, b := range []string{"containerd", "containerd-shim-runc-v2", "runc", LogProgram, NetProgram} {
		if err := p.checkBinaries(); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("%v", err)
		}
		if err := os.WriteFile(filepath.Join(bin, b), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.checkBinaries(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bin, "runc"), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := p.checkBinaries(); err == nil {
		t.Fatal("accepted a program that the group can replace")
	}
	cs := p.Checks()
	if c := cs[len(cs)-1]; c.OK || c.Fix != "run: chmod go-w '"+filepath.Join(bin, "runc")+"'" {
		t.Fatalf("no usable fix in %+v", c)
	}
}

func TestCgroupIsOnlyEverOurOwn(t *testing.T) {
	// The test does not run inside the engine's unit, so this must refuse.
	if _, err := ownCgroup(); err == nil {
		t.Fatal("accepted a cgroup that is not the engine's unit")
	}
}

func TestAutostartFile(t *testing.T) {
	text, err := autoText(`/home/a b/%h "x"\$y/gccontainers`, "/opt/engine", "/data")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		autoMark, "ExecStart=:\"/home/a b/%%h \\\"x\\\"\\\\$y/gccontainers\" engine start --engine-dir \"/opt/engine\"\n",
		"Environment=\"XDG_DATA_HOME=/data\"\n", "WantedBy=default.target\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if text, _ = autoText("/a", "/b", ""); strings.Contains(text, "Environment") {
		t.Error("an empty data folder was written")
	}
	for _, bad := range []string{"/a\nExecStart=/bin/evil", "/a\x00"} {
		if _, err := autoText(bad, "/b", ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAutostartLeavesOtherFilesAlone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	file, err := autoFile()
	if err != nil || file != filepath.Join(dir, "systemd/user", AutoUnit) {
		t.Fatal(file, err)
	}
	if changed, err := SetAutostart(Paths{}, false); changed || err != nil {
		t.Error("nothing was there:", changed, err)
	}
	os.MkdirAll(filepath.Dir(file), 0o700)
	os.WriteFile(file, []byte("[Unit]\n"), 0o600)
	for _, on := range []bool{true, false} {
		if _, err := SetAutostart(Paths{}, on); err == nil || !strings.Contains(err.Error(), "left alone") {
			t.Error(on, err)
		}
	}
	if b, _ := os.ReadFile(file); string(b) != "[Unit]\n" {
		t.Errorf("%q", b)
	}
}

func TestLockGivesUp(t *testing.T) {
	p := Paths{Runtime: t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	err := WithLock(context.Background(), p, func() error {
		time.AfterFunc(50*time.Millisecond, cancel)
		return WithLock(ctx, p, func() error { t.Error("two at a time"); return nil })
	})
	if !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
