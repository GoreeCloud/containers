package engine

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Check is one thing the engine needs from this computer.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Needed bool   `json:"needed"` // false for advice only
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Linger is the check that says whether the engine outlives a login.
const Linger = "keeps running after logout"

// Ready reports whether every needed check passed.
func Ready(cs []Check) bool {
	for _, c := range cs {
		if c.Needed && !c.OK {
			return false
		}
	}
	return true
}

// system is where the checks look, so tests can supply other answers.
type system struct {
	root     string // prefix for /proc, /sys and /etc
	uid      int
	name     string
	goos     string
	lookPath func(string) (string, error)
	isCgroup func(string) bool
	runtime  string
}

func host() system {
	s := system{uid: os.Getuid(), goos: runtime.GOOS + "/" + runtime.GOARCH, lookPath: exec.LookPath, runtime: os.Getenv("XDG_RUNTIME_DIR")}
	if u, err := user.Current(); err == nil {
		s.name = u.Username
	}
	s.isCgroup = func(p string) bool {
		var st unix.Statfs_t
		return unix.Statfs(p, &st) == nil && st.Type == unix.CGROUP2_SUPER_MAGIC
	}
	if s.runtime == "" {
		s.runtime = fmt.Sprintf("/run/user/%d", s.uid)
	}
	return s
}

func (s system) read(p string) string {
	b, _ := os.ReadFile(filepath.Join(s.root, p))
	return strings.TrimSpace(string(b))
}

// Checks inspects this computer. It changes nothing.
func (p Paths) Checks() []Check {
	cs := host().checks()
	c := Check{Name: "engine programs", OK: true, Needed: true, Detail: p.Bin}
	if err := p.checkBinaries(); err != nil {
		c.OK, c.Detail, c.Fix = false, err.Error(), "install the engine programs, or name their folder with --engine-dir"
		if shared := (sharedError{}); errors.As(err, &shared) {
			c.Detail = fmt.Sprintf("%s can be changed by other users (mode %o)", shared.path, shared.mode)
			c.Fix = shared.fix()
		}
	}
	return append(cs, c)
}

func (s system) checks() []Check {
	var out []Check
	add := func(name string, ok bool, good, bad, fix string) {
		c := Check{Name: name, OK: ok, Needed: true, Detail: good}
		if !ok {
			c.Detail, c.Fix = bad, fix
		}
		out = append(out, c)
	}
	add("platform", s.goos == "linux/amd64", s.goos, s.goos+" has not been tested", "use Linux on amd64")
	add("ordinary user", s.uid != 0, "not root", "running as root has not been tested", "run gccontainers as an ordinary user")

	nnp := ""
	for _, l := range strings.Split(s.read("/proc/self/status"), "\n") {
		if v, ok := strings.CutPrefix(l, "NoNewPrivs:"); ok {
			nnp = strings.TrimSpace(v)
		}
	}
	add("session limits", nnp == "0", "none that matter",
		"this session is not allowed to use helper programs with extra rights (NoNewPrivs)",
		"run from an ordinary login, not from a service or tool that sets NoNewPrivileges")

	_, err1 := s.lookPath("newuidmap")
	_, err2 := s.lookPath("newgidmap")
	add("user ID helpers", err1 == nil && err2 == nil, "newuidmap and newgidmap found", "newuidmap or newgidmap is missing", "install the uidmap package")

	_, _, uerr := s.subRange("/etc/subuid")
	_, _, gerr := s.subRange("/etc/subgid")
	add("user ID range", uerr == nil && gerr == nil, "65536 or more IDs set aside",
		"no range of 65536 IDs is set aside for this user", "ask an administrator to run: usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "+s.name)

	clone, max, aa := s.read("/proc/sys/kernel/unprivileged_userns_clone"), s.read("/proc/sys/user/max_user_namespaces"), s.read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	switch {
	case clone == "0" || max == "0":
		add("user namespaces", false, "", "turned off on this computer", "ask an administrator to turn on unprivileged user namespaces")
	case aa != "" && aa != "0":
		add("user namespaces", false, "", "AppArmor restricts them on this computer", "ask an administrator for an AppArmor profile that allows userns for gccontainers")
	default:
		add("user namespaces", true, "available", "", "")
	}

	got := strings.Fields(s.read(s.userSlice() + "/cgroup.controllers"))
	var missing []string
	for _, c := range []string{"cpu", "memory", "pids"} {
		found := false
		for _, g := range got {
			found = found || g == c
		}
		if !found {
			missing = append(missing, c)
		}
	}
	unified := s.isCgroup(filepath.Join(s.root, "/sys/fs/cgroup"))
	add("resource limits", unified && len(missing) == 0, "cpu, memory and pids can be limited",
		"these limits cannot be set: "+strings.Join(missing, ", "), "cgroup v2 and a systemd user session with delegated controllers are needed")

	_, errRun := s.lookPath("systemd-run")
	_, errBus := os.Stat(filepath.Join(s.root, s.runtime, "systemd", "private"))
	add("user session", errRun == nil && errBus == nil, "systemd user session found", "no systemd user session", "log in normally, or ask an administrator to run: loginctl enable-linger "+s.name)

	_, errLinger := os.Stat(filepath.Join(s.root, "/var/lib/systemd/linger", s.name))
	c := Check{Name: Linger, OK: s.name != "" && errLinger == nil, Detail: "yes"}
	if !c.OK {
		c.Detail, c.Fix = "no; containers stop when you log out", "loginctl enable-linger "+s.name
	}
	return append(out, c)
}

func (s system) userSlice() string {
	return fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service", s.uid, s.uid)
}

// subRange finds the first range of at least 65536 IDs for this user.
func (s system) subRange(file string) (start, count int, err error) {
	f, err := os.Open(filepath.Join(s.root, file))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		parts := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if len(parts) != 3 || (parts[0] != s.name && parts[0] != strconv.Itoa(s.uid)) || parts[0] == "" {
			continue
		}
		a, e1 := strconv.Atoi(parts[1])
		n, e2 := strconv.Atoi(parts[2])
		if e1 == nil && e2 == nil && a > 0 && n >= 65536 {
			return a, 65536, nil
		}
	}
	return 0, 0, fmt.Errorf("no range of 65536 IDs for %s in %s", s.name, file)
}
