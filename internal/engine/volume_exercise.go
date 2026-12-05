package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/internal/bundle"
	"github.com/GoreeCloud/containers/internal/volume"
)

type VolumeExerciseReport struct {
	volume.UseReport
	RunDirectory         string `json:"runDirectory"`
	MountVerified        bool   `json:"mountVerified"`
	ConfinementVerified  bool   `json:"confinementVerified"`
	ReadOnlyRootVerified bool   `json:"readOnlyRootVerified"`
	DeploymentAuthorized bool   `json:"deploymentAuthorized"`
}

func volumeDigest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
func disjointPaths(a, b string) bool {
	for _, p := range [][2]string{{a, b}, {b, a}} {
		r, e := filepath.Rel(p[0], p[1])
		if e != nil || filepath.IsLocal(r) {
			return false
		}
	}
	return true
}
func volumeEvidence(root *os.Root, name string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = errors.New("incomplete evidence")
	}
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	observed, e := root.ReadFile(name)
	if e != nil || !reflect.DeepEqual(raw, observed) {
		return errors.New("evidence readback failed")
	}
	dir, e := root.Open(".")
	if e != nil {
		return e
	}
	return errors.Join(dir.Sync(), dir.Close())
}
func checkVolumeProfile(s *bundle.Spec) error {
	if e := bundle.RequireSingleCallerMapping(s, uint32(os.Geteuid()), uint32(os.Getegid())); e != nil {
		return e
	}
	return checkVolumeProfileCommon(s)
}
func checkVolumeProfileCommon(s *bundle.Spec) error {
	if s.Linux.Resources == nil || s.Linux.Resources.Pids == nil || s.Linux.Resources.Pids.Limit != 32 || s.Process.Cwd != "/" || len(s.Process.Args) < 1 || len(s.Process.Args) > 2 || !reflect.DeepEqual(s.Process.Env, []string{"PATH=/bin"}) || len(s.Annotations) != 0 || s.Hostname != "" {
		return errors.New("restricted volume fixture profile required")
	}
	if len(s.Mounts) != 3 {
		return errors.New("base fixture must have exactly proc/dev/devpts")
	}
	for _, m := range s.Mounts {
		if m.Destination != "/proc" && m.Destination != "/dev" && m.Destination != "/dev/pts" {
			return errors.New("unexpected base fixture mount")
		}
	}
	if s.Linux.Seccomp == nil || s.Linux.Seccomp.DefaultAction != "SCMP_ACT_ERRNO" || !reflect.DeepEqual(s.Linux.Seccomp.Architectures, []string{"SCMP_ARCH_X86_64"}) {
		return errors.New("restricted volume seccomp required")
	}
	allowed := map[string]bool{}
	for _, n := range strings.Fields("execve read write close exit exit_group brk mmap mprotect munmap arch_prctl set_tid_address set_robust_list rseq prlimit64 getrandom readlink readlinkat openat newfstatat fstat fstatfs statfs fsync getdents64 lseek getpid getuid getgid geteuid getegid prctl capget rt_sigaction rt_sigprocmask rt_sigreturn clock_nanosleep nanosleep clock_gettime gettid futex fcntl getcwd statx access faccessat2") {
		allowed[n] = true
	}
	for _, raw := range s.Linux.Seccomp.Syscalls {
		var rule struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
		}
		if json.Unmarshal(raw, &rule) != nil || rule.Action != "SCMP_ACT_ALLOW" {
			return errors.New("restricted volume syscall rule required")
		}
		for _, n := range rule.Names {
			if !allowed[n] {
				return errors.New("volume fixture syscall outside reviewed subset")
			}
		}
	}
	return nil
}

// mountInfoPath decodes only the escapes emitted by the Linux mountinfo ABI.
// It never treats the decoded filesystem root or mountpoint as source identity.
func mountInfoPath(raw string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			continue
		}
		if i+3 >= len(raw) {
			return "", errors.New("truncated mount path escape")
		}
		switch raw[i+1 : i+4] {
		case "040":
			b.WriteByte(' ')
		case "011":
			b.WriteByte('\t')
		case "012":
			b.WriteByte('\n')
		case "134":
			b.WriteByte('\\')
		default:
			return "", errors.New("invalid mount path escape")
		}
		i += 3
	}
	p := b.String()
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return "", errors.New("invalid mount path")
	}
	return p, nil
}

func mountInfoNumber(raw string, nonzero bool) bool {
	n, e := strconv.ParseUint(raw, 10, 64)
	return e == nil && strconv.FormatUint(n, 10) == raw && (!nonzero || n != 0)
}

func checkVolumeMountInfo(raw, target, mode string) error {
	if mode != "ro" && mode != "rw" {
		return errors.New("invalid access mode")
	}
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" {
		return errors.New("invalid volume mount target")
	}
	found, root := 0, 0
	ids := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			return errors.New("invalid mount observation")
		}
		dev := strings.Split(f[2], ":")
		if !mountInfoNumber(f[0], true) || !mountInfoNumber(f[1], true) ||
			len(dev) != 2 || !mountInfoNumber(dev[0], false) || !mountInfoNumber(dev[1], false) || ids[f[0]] {
			return errors.New("invalid or duplicate mount identity")
		}
		ids[f[0]] = true
		sep := -1
		for i, v := range f {
			if v == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || sep+4 != len(f) {
			return errors.New("invalid mount record")
		}
		if _, err := mountInfoPath(f[3]); err != nil {
			return err
		}
		point, err := mountInfoPath(f[4])
		if err != nil {
			return err
		}
		flags := map[string]bool{}
		for _, x := range strings.Split(f[5], ",") {
			if x == "" || flags[x] {
				return errors.New("ambiguous mount flags")
			}
			flags[x] = true
		}
		if point == "/" {
			root++
			if !flags["ro"] || flags["rw"] {
				return errors.New("root filesystem not read-only")
			}
		}
		if strings.HasPrefix(point, target+"/") {
			return errors.New("nested volume mount")
		}
		if point != target {
			continue
		}
		found++
		if !flags[mode] || flags[map[string]string{"ro": "rw", "rw": "ro"}[mode]] || !flags["nosuid"] || !flags["nodev"] || !flags["noexec"] {
			return errors.New("volume mount flags mismatch")
		}
		for _, x := range f[6:sep] {
			if x != "unbindable" {
				return errors.New("nonprivate or unrecognized volume mount propagation")
			}
		}
	}
	if root != 1 || found != 1 {
		return errors.New("exact volume and root mounts required")
	}
	return nil
}
func (e *Engine) observeVolumeMount(ctx context.Context, id, dir, source, target, mode string, created bool, expected *InstanceBinding) error {
	return e.mutate(ctx, id, func() error { return e.observeVolumeMountLocked(ctx, id, dir, source, target, mode, created, expected) })
}
func (e *Engine) observeVolumeMountLocked(ctx context.Context, id, dir, source, target, mode string, created bool, expected *InstanceBinding) error {
	return e.observeVolumeMountProfileLocked(ctx, id, dir, source, target, mode, created, expected, uint32(os.Geteuid()), uint32(os.Getegid()))
}
func (e *Engine) observeVolumeMountProfileLocked(ctx context.Context, id, dir, source, target, mode string, created bool, expected *InstanceBinding, uid, gid uint32) error {
	state, err := e.readState(ctx, id)
	if err != nil || state.PID <= 0 {
		return errors.New("volume process unavailable")
	}
	if created && state.Status != "created" || !created && state.Status != "running" {
		return errors.New("volume state mismatch")
	}
	var fields struct {
		Bundle string `json:"bundle"`
	}
	raw, err := e.call(ctx, "state", id)
	if err != nil || json.Unmarshal(raw, &fields) != nil || fields.Bundle != dir {
		return errors.New("volume bundle mismatch")
	}
	if expected != nil {
		st, b, err := e.boundState(ctx, id, dir)
		if err != nil || st != state || !sameBinding(*expected, b, "running") {
			return errors.New("volume binding mismatch")
		}
	}
	p := "/proc/" + strconv.FormatInt(state.PID, 10)
	proc, err := os.OpenRoot(p)
	if err != nil {
		return err
	}
	defer proc.Close()
	initial, err := boundedKernelRead(proc, "stat")
	if err != nil {
		return err
	}
	gen, err := procGeneration(initial, state.PID)
	if err != nil {
		return err
	}
	read := func() error {
		for _, kind := range []string{"mnt", "user", "net", "pid", "ipc", "uts"} {
			h, err := os.Stat("/proc/self/ns/" + kind)
			if err != nil {
				return err
			}
			g, err := os.Stat(p + "/ns/" + kind)
			if err != nil || os.SameFile(h, g) {
				return errors.New("private guest namespace required")
			}
		}
		data, err := boundedKernelRead(proc, "mountinfo")
		if err != nil {
			return err
		}
		if err = checkVolumeMountInfo(data, target, mode); err != nil {
			return err
		}
		a, err := os.Lstat(source)
		if err != nil || !a.IsDir() {
			return errors.New("reserved source unavailable")
		}
		b, err := os.Stat(p + "/root" + target)
		if err != nil || !b.IsDir() || !os.SameFile(a, b) {
			return errors.New("mounted source identity unavailable or changed")
		}
		if !created {
			status, err := boundedKernelRead(proc, "status")
			if err != nil {
				return err
			}
			if _, err = observeDelegatedStatus(status, uid, gid); err != nil {
				return err
			}
			netdev, err := boundedKernelRead(proc, "net/dev")
			if err != nil {
				return err
			}
			n, err := parseNetDevices(netdev)
			if err != nil || !n.LoopbackOnly {
				return errors.New("volume fixture network not isolated")
			}
		}
		return ctx.Err()
	}
	if err = read(); err != nil {
		return err
	}
	if err = read(); err != nil {
		return err
	}
	final, err := boundedKernelRead(proc, "stat")
	if err != nil {
		return err
	}
	next, err := procGeneration(final, state.PID)
	after, se := e.readState(ctx, id)
	if err != nil || se != nil || gen != next || after != state {
		return errors.New("volume process changed")
	}
	return nil
}

// RunReservedVolumeExercise is finite, explicitly scoped, single-caller
// OCI qualification, NOT native Stack or delegated nonroot guest support.
// No ordinary Create or authenticated catalog admission changes.
func RunReservedVolumeExercise(ctx context.Context, c volume.UseContract, source, snapshotPin, parent, binary string) (VolumeExerciseReport, error) {
	return runReservedVolumeExercise(ctx, c, source, snapshotPin, parent, binary, "")
}
func RunDelegatedVolumeFixture(ctx context.Context, c volume.UseContract, source, snapshotPin, parent, binary, helperPin string) (VolumeExerciseReport, error) {
	return VolumeExerciseReport{UseReport: volume.UseReport{RecoveryReviewRequired: true}}, errors.New("delegated mount source observation not qualified; execution disabled")
}

// Review-only candidate; do not enable until exact mount observation and
// interrupted ownership handoff recovery are independently qualified.
func runDelegatedVolumeFixtureCandidate(ctx context.Context, c volume.UseContract, source, snapshotPin, parent, binary, helperPin string) (VolumeExerciseReport, error) {
	empty := VolumeExerciseReport{UseReport: volume.UseReport{RecoveryReviewRequired: true}}
	w := filepath.Dir(c.Store)
	if filepath.Dir(w) != "/tmp" || !strings.HasPrefix(filepath.Base(w), "gc-vps-canary.") || filepath.Base(c.Store) != "store" || parent != filepath.Join(w, "volume-runs") || source != filepath.Join(w, "bundle") || c.VolumeID != "fixture" || c.Target != "/data/fixture" || !helperDigestPattern.MatchString(helperPin) {
		return empty, errors.New("exact isolated synthetic delegated fixture required")
	}
	f, e := pinnedNamespaceTool("/usr/bin/unshare", helperPin)
	if e != nil {
		return empty, e
	}
	f.Close()
	return runReservedVolumeExercise(ctx, c, source, snapshotPin, parent, binary, helperPin)
}
func runReservedVolumeExercise(ctx context.Context, c volume.UseContract, source, snapshotPin, parent, binary, helperPin string) (VolumeExerciseReport, error) {
	r := VolumeExerciseReport{UseReport: volume.UseReport{RecoveryReviewRequired: true}}
	if ctx == nil || os.Geteuid() == 0 || filepath.Base(binary) != "runc" {
		return r, errors.New("nonroot reviewed runtime required")
	}
	if err := VerifyManagedStaging(ctx); err != nil {
		return r, err
	}
	for _, p := range []string{source, parent, c.Store} {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || real != p || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return r, errors.New("clean private volume fixture paths required")
		}
	}
	if !disjointPaths(source, c.Store) || !disjointPaths(parent, c.Store) || !disjointPaths(parent, source) {
		return r, errors.New("separate private roots required")
	}
	if err := privateDir(parent); err != nil {
		return r, err
	}
	dir, err := os.MkdirTemp(parent, "volume-exercise-")
	if err != nil {
		return r, err
	}
	r.RunDirectory = dir
	root, err := os.OpenRoot(dir)
	if err != nil {
		return r, err
	}
	defer root.Close()
	var snapshot bundle.SnapshotReport
	if helperPin != "" {
		snapshot, err = bundle.SnapshotDelegated(ctx, source, dir)
	} else {
		snapshot, err = bundle.Snapshot(ctx, source, dir)
	}
	if err != nil || snapshot.ContentSHA256 != snapshotPin {
		return r, errors.New("exact source snapshot required")
	}
	s, err := bundle.Load(snapshot.Directory)
	if err != nil {
		return r, err
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if helperPin != "" {
		uid, gid, err = delegatedVolumeMapping(s)
		if err != nil {
			return r, err
		}
		if err = checkVolumeProfileCommon(s); err != nil {
			return r, err
		}
		if err = bundle.ValidateDelegatedLayout(ctx, snapshot.Directory, s); err != nil {
			return r, err
		}
	} else if err = checkVolumeProfile(s); err != nil {
		return r, err
	}
	sourcePath := filepath.Join(c.Store, c.VolumeID)
	mount := bundle.Mount{Destination: c.Target, Type: "bind", Source: sourcePath, Options: []string{"bind", "nosuid", "nodev", "noexec", c.Mode}}
	s.Mounts = append(s.Mounts, mount)
	raw, err := json.Marshal(s)
	if err != nil {
		return r, err
	}
	configPin := volumeDigest(raw)
	b, err := os.OpenRoot(snapshot.Directory)
	if err != nil {
		return r, err
	}
	defer b.Close()
	f, err := b.OpenFile("config-volume.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return r, err
	}
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = errors.New("incomplete mount config")
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return r, err
	}
	if err = b.Rename("config-volume.json", "config.json"); err != nil {
		return r, err
	}
	bf, err := b.Open(".")
	if err != nil {
		return r, err
	}
	if err = errors.Join(bf.Sync(), bf.Close()); err != nil {
		return r, err
	}
	if _, err = bundle.LoadReservedVolume(snapshot.Directory, mount, configPin); err != nil {
		return r, err
	}
	if err = root.Mkdir("runtime", 0700); err != nil {
		return r, err
	}
	state, err := PrepareStateRoot(filepath.Join(dir, "runtime"))
	if err != nil {
		return r, err
	}
	rt, err := New(binary, state, nil)
	if err != nil {
		return r, err
	}
	inv, err := rt.Inventory(ctx)
	if err != nil || inv.RecoveryRequired || len(inv.Entries) != 0 {
		return r, errors.New("fresh runtime required")
	}
	// The staging scope contains only one such execution; unique private
	// runtime root and unique ID prevent touching any pre-existing workload.
	id := "gc-vol-" + strings.TrimPrefix(volumeDigest([]byte(dir)), "sha256:")[:32]
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(boot) > 128 || len(boot) == 0 {
		return r, errors.New("boot evidence unavailable")
	}
	stateInfo, err := os.Lstat(state)
	if err != nil {
		return r, err
	}
	st, ok := stateInfo.Sys().(*syscall.Stat_t)
	if !ok || privateStateInfo(stateInfo) != nil {
		return r, errors.New("private state identity required")
	}
	descriptor := volumeUseDescriptor{ID: id, State: state, Bundle: snapshot.Directory, SnapshotSHA256: snapshotPin, ConfigSHA256: configPin, BootSHA256: volumeDigest(boot), ReservationSHA256: c.ReservationSHA256, FinalSHA256: c.FinalSHA256, StateDevice: uint64(st.Dev), StateInode: st.Ino, OwnershipHelperSHA256: helperPin}
	desc, err := json.Marshal(descriptor)
	if err != nil {
		return r, err
	}
	if err = volumeEvidence(root, "use.json", descriptor); err != nil {
		return r, err
	}
	c.UseDirectory = dir
	c.UseSHA256 = volumeDigest(desc)
	execute := func(path string, check func() error) error {
		if path != sourcePath {
			return errors.New("source contract changed")
		}
		validate := func() error {
			if err := check(); err != nil {
				return err
			}
			if _, err := bundle.LoadReservedVolume(snapshot.Directory, mount, configPin); err != nil {
				return err
			}
			return ctx.Err()
		}
		if err := rt.mutate(ctx, id, func() error {
			if err := validate(); err != nil {
				return err
			}
			_, err := rt.callWithResources(ctx, s.Linux.Resources, "create", "--bundle", snapshot.Directory, id)
			return err
		}); err != nil {
			return err
		}
		if err := rt.mutate(ctx, id, func() error {
			if err := rt.observeVolumeMountProfileLocked(ctx, id, snapshot.Directory, path, c.Target, c.Mode, true, nil, uid, gid); err != nil {
				return err
			}
			if err := validate(); err != nil {
				return err
			}
			_, err := rt.call(ctx, "start", id)
			return err
		}); err != nil {
			return err
		}
		binding, err := rt.CaptureBinding(ctx, id, snapshot.Directory)
		if err != nil {
			return err
		}
		if err = volumeEvidence(root, "binding.json", binding); err != nil {
			return err
		}
		if err = rt.mutate(ctx, id, func() error {
			return rt.observeVolumeMountProfileLocked(ctx, id, snapshot.Directory, path, c.Target, c.Mode, false, &binding, uid, gid)
		}); err != nil {
			return err
		}
		r.MountVerified = true
		r.ReadOnlyRootVerified = true
		r.ConfinementVerified = true
		if _, err = rt.WaitStopped(ctx, id, 10*time.Second); err != nil {
			return err
		}
		if status, err := rt.CheckBinding(ctx, binding); err != nil || status != "stopped" {
			return errors.New("exact stopped binding required")
		}
		if err = rt.DeleteBound(ctx, binding); err != nil {
			return err
		}
		if err = rt.CheckAbsentBinding(ctx, binding); err != nil {
			return err
		}
		inv, err := rt.Inventory(ctx)
		if err != nil || inv.RecoveryRequired || len(inv.Entries) != 0 {
			return errors.New("volume runtime cleanup not verified")
		}
		if err = check(); err != nil {
			return err
		}
		return volumeEvidence(root, "runtime-cleanup.json", volumeRuntimeCleanup{UseSHA256: c.UseSHA256, Binding: binding})
	}
	complete := func(v volume.UseReport) error { return volumeEvidence(root, "cleanup-verified.json", v) }
	if helperPin == "" {
		r.UseReport, err = volume.WithReservedUse(ctx, c, execute, complete)
	} else {
		f, i, e := openFixtureVolume(sourcePath)
		if e != nil {
			return r, e
		}
		defer f.Close()
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok {
			return r, errors.New("fixture identity unavailable")
		}
		user, e := os.Readlink("/proc/self/ns/user")
		if e != nil {
			return r, e
		}
		p := ownerInput{Mode: c.Mode, HostUser: user, CallerUID: uint32(os.Geteuid()), CallerGID: uint32(os.Getegid()), SubUID: uid, SubGID: gid, Device: uint64(st.Dev), Inode: st.Ino}
		r.UseReport, err = volume.WithReservedDelegatedFixtureUse(ctx, c, uid, gid, func(prepare bool) error {
			p.Prepare = prepare
			now, e := os.Lstat(sourcePath)
			if e != nil || !os.SameFile(i, now) {
				return errors.New("fixture identity changed")
			}
			return volumeOwnerHandoff(ctx, f, p, helperPin)
		}, execute, complete)
	}

	if err == nil {
		if e := volumeEvidence(root, "result.json", r); e != nil {
			r.RecoveryReviewRequired = true
			return r, e
		}
	}
	return r, err
}
