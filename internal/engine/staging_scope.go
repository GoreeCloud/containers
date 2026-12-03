package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var stagingScopeName = regexp.MustCompile("^gc-containers-canary-[a-zA-Z0-9-]{1,80}[.]scope$")
var stagingManagedServiceName = regexp.MustCompile("^gc-containers-canary-managed-[a-zA-Z0-9-]{1,72}[.]service$")

func unifiedMembership(raw string) (string, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::/") {
		return "", errors.New("single unified cgroup membership required")
	}
	path := strings.TrimPrefix(lines[0], "0::/")
	if !filepath.IsLocal(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid cgroup membership")
	}
	return path, nil
}
func stagingParent(raw string) (string, error) {
	p, e := unifiedMembership(raw)
	if e != nil {
		return "", e
	}
	parent := filepath.Dir(p)
	if filepath.Base(p) != "launcher" || !(stagingScopeName.MatchString(filepath.Base(parent)) || stagingManagedServiceName.MatchString(filepath.Base(parent))) || parent == filepath.Base(parent) {
		return "", errors.New("dedicated staging launcher scope required")
	}
	return parent, nil
}
func stagingGuestPath(raw, id, scope string) (string, error) {
	p, e := resourceCgroupPath(raw, id)
	if e != nil {
		return "", e
	}
	rel, e := filepath.Rel(scope, p)
	if e != nil || !filepath.IsLocal(rel) || rel == "." || rel == "launcher" || strings.HasPrefix(rel, "launcher/") {
		return "", errors.New("guest outside dedicated staging subtree")
	}
	return p, nil
}

// An opt-in staging guard, not generic cgroup placement or production policy.
// The scope is derived from the caller's actual kernel membership, never
// from a caller-supplied arbitrary cgroup path. No cgroup writes.
func stagingGuardEnabled() (bool, error) {
	switch os.Getenv("GC_REQUIRE_STAGING_SCOPE") {
	case "":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, errors.New("invalid staging scope guard option")
	}
}
func verifyStagingScope(ctx context.Context, state *RuntimeState) error {
	if ctx == nil {
		return errors.New("context required")
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	self, e := os.OpenRoot("/proc/self")
	if e != nil {
		return e
	}
	defer self.Close()
	raw, e := boundedKernelRead(self, "cgroup")
	if e != nil {
		return e
	}
	scope, e := stagingParent(raw)
	if e != nil {
		return e
	}
	cg, e := os.OpenRoot("/sys/fs/cgroup")
	if e != nil {
		return e
	}
	defer cg.Close()
	root, e := cg.OpenRoot(scope)
	if e != nil {
		return errors.New("staging scope unavailable")
	}
	defer root.Close()
	info, e := root.Stat(".")
	if e != nil {
		return e
	}
	// Both reads must agree, including the finite outer budget.
	before, e := stagingBudget(root)
	if e != nil {
		return e
	}
	if state != nil {
		if state.PID <= 0 {
			return errors.New("staging guest PID unavailable")
		}
		proc, e := os.OpenRoot("/proc/" + strconv.FormatInt(state.PID, 10))
		if e != nil {
			return e
		}
		defer proc.Close()
		rawStat, e := boundedKernelRead(proc, "stat")
		if e != nil {
			return e
		}
		generation, e := procGeneration(rawStat, state.PID)
		if e != nil {
			return e
		}
		m, e := boundedKernelRead(proc, "cgroup")
		if e != nil {
			return e
		}
		guest, e := stagingGuestPath(m, state.ID, scope)
		if e != nil {
			return e
		}
		g, e := cg.OpenRoot(guest)
		if e != nil {
			return e
		}
		defer g.Close()
		guestInfo, e := g.Stat(".")
		if e != nil {
			return e
		}
		members, e := boundedKernelRead(g, "cgroup.procs")
		if e != nil {
			return e
		}
		found := false
		for _, p := range strings.Fields(members) {
			if p == strconv.FormatInt(state.PID, 10) {
				found = true
			}
		}
		if !found {
			return errors.New("staging guest membership unavailable")
		}
		again, e := boundedKernelRead(proc, "cgroup")
		if e != nil || again != m {
			return errors.New("staging guest membership changed")
		}
		end, e := boundedKernelRead(proc, "stat")
		if e != nil {
			return e
		}
		endGeneration, e := procGeneration(end, state.PID)
		if e != nil || endGeneration != generation {
			return errors.New("staging guest generation changed")
		}
		current, e := cg.Stat(guest)
		if e != nil || !os.SameFile(guestInfo, current) {
			return errors.New("staging guest cgroup identity changed")
		}

	}
	after, e := stagingBudget(root)
	if e != nil || before != after {
		return errors.New("staging scope budget changed")
	}
	again, e := boundedKernelRead(self, "cgroup")
	if e != nil || again != raw {
		return errors.New("staging launcher membership changed")
	}
	current, e := cg.Stat(scope)
	if e != nil || !os.SameFile(info, current) {
		return errors.New("staging scope identity changed")
	}
	return ctx.Err()
}

func stagingBudget(root *os.Root) ([4]string, error) {
	var evidence [4]string
	enabled, e := boundedKernelRead(root, "cgroup.subtree_control")
	if e != nil {
		return evidence, e
	}
	fields := " " + strings.Join(strings.Fields(enabled), " ") + " "
	for _, name := range []string{"cpu", "memory", "pids"} {
		if !strings.Contains(fields, " "+name+" ") {
			return evidence, errors.New("staging controller not delegated")
		}
	}
	// The outer bound is mandatory even if all individual guests have limits.
	cpu, e := boundedKernelRead(root, "cpu.max")
	if e != nil {
		return evidence, e
	}
	parts := strings.Fields(cpu)
	if len(parts) != 2 || parts[1] != "100000" {
		return evidence, errors.New("invalid staging scope CPU limit")
	}
	q, e := strconv.ParseUint(parts[0], 10, 64)
	if e != nil || q == 0 || q > 200000 {
		return evidence, errors.New("staging CPU scope exceeds budget")
	}
	evidence[0] = strings.Join(strings.Fields(enabled), " ")
	evidence[1] = strings.Join(parts, " ")
	for i, limit := range []struct {
		name string
		max  uint64
	}{{"memory.max", 512 << 20}, {"pids.max", 128}} {
		n, max := limit.name, limit.max
		value, e := boundedKernelRead(root, n)
		if e != nil {
			return evidence, e
		}
		v, e := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if e != nil || v == 0 || v > max {
			return evidence, errors.New("staging scope exceeds budget")
		}
		evidence[i+2] = strconv.FormatUint(v, 10)
	}
	return evidence, nil
}

// VerifyManagedStaging requires the existing opt-in bounded staging guard.
// Neither a service name nor an environment flag alone authorizes operation.
func VerifyManagedStaging(ctx context.Context) error {
	enabled, e := stagingGuardEnabled()
	if e != nil || !enabled {
		return errors.New("managed supervisor requires bounded staging guard")
	}
	return verifyStagingScope(ctx, nil)
}
