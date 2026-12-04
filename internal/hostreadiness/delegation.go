package hostreadiness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// DelegationReport contains caller-local cgroup observations, not an
// authorization or proof that a new child can be created or constrained.
type DelegationReport struct {
	ReadOnly                     bool `json:"readOnly"`
	RootlessCaller               bool `json:"rootlessCaller"`
	UnifiedMembershipObserved    bool `json:"unifiedMembershipObserved"`
	CgroupV2FilesystemObserved   bool `json:"cgroupV2FilesystemObserved"`
	CurrentPIDObserved           bool `json:"currentPIDObserved"`
	AtHierarchyRoot              bool `json:"atHierarchyRoot"`
	DomainCgroupObserved         bool `json:"domainCgroupObserved"`
	CPUAvailable                 bool `json:"cpuAvailable"`
	MemoryAvailable              bool `json:"memoryAvailable"`
	PIDsAvailable                bool `json:"pidsAvailable"`
	CPUSubtreeEnabled            bool `json:"cpuSubtreeEnabled"`
	MemorySubtreeEnabled         bool `json:"memorySubtreeEnabled"`
	PIDsSubtreeEnabled           bool `json:"pidsSubtreeEnabled"`
	DirectoryWriteAccessObserved bool `json:"directoryWriteAccessObserved"`
	ProcsWriteAccessObserved     bool `json:"procsWriteAccessObserved"`
	SubtreeWriteAccessObserved   bool `json:"subtreeWriteAccessObserved"`
	DelegationVerified           bool `json:"delegationVerified"`
	DeploymentAuthorized         bool `json:"deploymentAuthorized"`
}

func unifiedMembership(raw string) (string, error) {
	var result string
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		p := strings.TrimPrefix(line, "0::")
		if result != "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return "", errors.New("invalid unified cgroup membership")
		}
		result = p
	}
	if result == "" {
		return "", errors.New("unified cgroup membership unavailable")
	}
	return result, nil
}

func pidObserved(raw string, pid int) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid observer PID")
	}
	found := false
	for _, line := range strings.Fields(raw) {
		n, e := strconv.ParseUint(line, 10, 32)
		if e != nil {
			return false, errors.New("invalid cgroup PID data")
		}
		if n == uint64(pid) {
			found = true
		}
	}
	return found, nil
}

func boundedCgroupRead(ctx context.Context, root *os.Root, name string) (string, error) {
	if e := ctx.Err(); e != nil {
		return "", e
	}
	f, e := root.Open(name)
	if e != nil {
		return "", e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() {
		return "", errors.New("invalid cgroup fact")
	}
	var fs syscall.Statfs_t
	if e = syscall.Fstatfs(int(f.Fd()), &fs); e != nil || fs.Type != 0x63677270 {
		return "", errors.New("cgroup fact filesystem changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return "", errors.New("cgroup fact exceeds bound")
	}
	return string(b), ctx.Err()
}

// InspectDelegation never creates a cgroup, writes a control file or moves a
// process. Paths/PIDs are intentionally omitted. Access uses the real caller
// identity only when it matches the effective identity.
func InspectDelegation(ctx context.Context) (DelegationReport, error) {
	var empty DelegationReport
	if ctx == nil {
		return empty, errors.New("context required")
	}
	r := DelegationReport{ReadOnly: true, RootlessCaller: os.Geteuid() != 0}
	readMembership := func() (string, error) {
		raw, e := readKernelFact(ctx, os.DirFS("/"), "proc/self/cgroup")
		if e != nil {
			return "", e
		}
		return unifiedMembership(raw)
	}
	p, e := readMembership()
	if e != nil {
		return empty, e
	}
	r.UnifiedMembershipObserved = true
	r.AtHierarchyRoot = p == "/"
	const base = "/sys/fs/cgroup"
	full := filepath.Join(base, p)
	real, e := filepath.EvalSymlinks(full)
	if e != nil || real != full {
		return empty, errors.New("cgroup path unavailable or symlinked")
	}
	before, e := os.Lstat(full)
	if e != nil || !before.IsDir() {
		return empty, errors.New("cgroup directory unavailable")
	}
	root, e := os.OpenRoot(full)
	if e != nil {
		return empty, errors.New("cgroup anchor unavailable")
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return empty, e
	}
	defer dir.Close()
	opened, e := dir.Stat()
	if e != nil || !os.SameFile(before, opened) {
		return empty, errors.New("cgroup anchor changed")
	}
	var fs syscall.Statfs_t
	if e = syscall.Fstatfs(int(dir.Fd()), &fs); e != nil || fs.Type != 0x63677270 {
		return empty, errors.New("unified cgroup filesystem not observed")
	}
	r.CgroupV2FilesystemObserved = true
	procs, e := boundedCgroupRead(ctx, root, "cgroup.procs")
	if e != nil {
		return empty, e
	}
	r.CurrentPIDObserved, e = pidObserved(procs, os.Getpid())
	if e != nil || !r.CurrentPIDObserved {
		return empty, errors.New("caller membership not observed")
	}
	typ, e := boundedCgroupRead(ctx, root, "cgroup.type")
	if e == nil {
		r.DomainCgroupObserved = strings.TrimSpace(typ) == "domain"
	} else if !r.AtHierarchyRoot {
		return empty, e
	}
	controllers, e := boundedCgroupRead(ctx, root, "cgroup.controllers")
	if e != nil {
		return empty, e
	}
	subtree, e := boundedCgroupRead(ctx, root, "cgroup.subtree_control")
	if e != nil {
		return empty, e
	}
	has := func(s, n string) bool {
		for _, v := range strings.Fields(s) {
			if v == n {
				return true
			}
		}
		return false
	}
	r.CPUAvailable = has(controllers, "cpu")
	r.MemoryAvailable = has(controllers, "memory")
	r.PIDsAvailable = has(controllers, "pids")
	r.CPUSubtreeEnabled = has(subtree, "cpu")
	r.MemorySubtreeEnabled = has(subtree, "memory")
	r.PIDsSubtreeEnabled = has(subtree, "pids")
	if r.RootlessCaller && os.Getuid() == os.Geteuid() && os.Getgid() == os.Getegid() {
		// W_OK and X_OK access probes only; never open controls for writing.
		anchor := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
		r.DirectoryWriteAccessObserved = syscall.Access(anchor, 3) == nil
		r.ProcsWriteAccessObserved = syscall.Access(anchor+"/cgroup.procs", 2) == nil
		r.SubtreeWriteAccessObserved = syscall.Access(anchor+"/cgroup.subtree_control", 2) == nil
	}
	current, e := os.Lstat(full)
	if e != nil || !os.SameFile(before, current) {
		return empty, errors.New("cgroup identity changed")
	}
	again, e := readMembership()
	if e != nil || again != p {
		return empty, errors.New("caller cgroup changed")
	}
	procs, e = boundedCgroupRead(ctx, root, "cgroup.procs")
	if e != nil {
		return empty, e
	}
	present, e := pidObserved(procs, os.Getpid())
	if e != nil || !present {
		return empty, errors.New("caller membership changed")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	return r, nil
}
