package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/GoreeCloud/containers/internal/health"
)

type HealthRequest struct {
	Port         int
	Path         string
	BodySHA256   string
	TimeoutMS    int
	HelperSHA256 string
}
type activeHealthInput struct {
	Request                                HealthRequest
	HostUser, HostNet, GuestUser, GuestNet string
	CallerUID, CallerGID                   int
}

var userNSPattern = regexp.MustCompile(`^user:\[[1-9][0-9]{0,19}\]$`)
var helperDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (p HealthRequest) expectation() (health.HTTPExpectation, error) {
	v := health.HTTPExpectation{Path: p.Path, BodySHA256: p.BodySHA256, Timeout: time.Duration(p.TimeoutMS) * time.Millisecond}
	if p.Port < 1024 || p.Port > 65535 || p.TimeoutMS < 100 || p.TimeoutMS > 5000 || !helperDigestPattern.MatchString(p.HelperSHA256) {
		return v, errors.New("invalid active health request")
	}
	return v, v.Validate()
}

func pinnedNSHelper(pin string) (*os.File, error) {
	return pinnedNamespaceTool("/usr/bin/nsenter", pin)
}
func pinnedNamespaceTool(path, pin string) (*os.File, error) {
	if path != "/usr/bin/nsenter" && path != "/usr/bin/unshare" {
		return nil, errors.New("unsupported namespace tool")
	}
	for _, dir := range []string{"/", "/usr", "/usr/bin"} {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return nil, errors.New("untrusted namespace helper directory")
		}
		if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 {
			return nil, errors.New("untrusted namespace helper directory owner")
		}
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	valid := false
	defer func() {
		if !valid {
			f.Close()
		}
	}()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0755 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || st.Size() < 1 || st.Size() > 2<<20 {
		return nil, errors.New("untrusted namespace helper")
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 || s.Gid != 0 {
		return nil, errors.New("untrusted namespace helper owner")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (2<<20)+1))
	if e != nil || n != st.Size() || fmt.Sprintf("sha256:%x", h.Sum(nil)) != pin {
		return nil, errors.New("namespace helper pin mismatch")
	}
	now, e := os.Lstat(path)
	if e != nil || !os.SameFile(st, now) || now.Size() != st.Size() || !now.ModTime().Equal(st.ModTime()) {
		return nil, errors.New("namespace helper changed")
	}
	valid = true
	return f, nil
}

// VerifyHealthHelper verifies the fixed root-owned helper before a startup
// mutation. Each active probe still independently opens and pins it.
func VerifyHealthHelper(pin string) error {
	if !helperDigestPattern.MatchString(pin) {
		return errors.New("exact namespace helper pin required")
	}
	f, err := pinnedNSHelper(pin)
	if err != nil {
		return err
	}
	return f.Close()
}

// ProbeBoundHTTP connects only to an exact loopback listener in the live
// receipt-bound namespace. The first-party child retains no capabilities.
// No arbitrary address, guest command, host namespace, or network mutation.
func (e *Engine) ProbeBoundHTTP(ctx context.Context, want InstanceBinding, p HealthRequest) (health.Observation, error) {
	var result health.Observation
	if _, err := p.expectation(); err != nil {
		return result, err
	}
	if os.Geteuid() == 0 || !e.lockMutations {
		return result, errors.New("nonroot reviewed runtime required")
	}
	err := e.mutate(ctx, want.ID, func() error {
		state, b, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || state.Status != "running" || !sameBinding(want, b, "running") {
			return errors.New("live reviewed binding required")
		}
		path := "/proc/" + strconv.FormatInt(state.PID, 10)
		proc, err := os.OpenRoot(path)
		if err != nil {
			return err
		}
		defer proc.Close()
		listener := func() (uint64, error) {
			raw, err := boundedKernelRead(proc, "net/dev")
			if err != nil {
				return 0, err
			}
			n, err := parseNetDevices(raw)
			if err != nil || !n.LoopbackOnly {
				return 0, errors.New("loopback-only guest required")
			}
			raw, err = boundedKernelRead(proc, "net/tcp")
			if err != nil {
				return 0, err
			}
			i, err := parseLoopbackListener(raw, p.Port)
			if err != nil || i == 0 {
				return 0, errors.New("exact guest loopback listener required")
			}
			return i, nil
		}
		first, err := listener()
		if err != nil {
			return err
		}
		hostUser, err := os.Readlink("/proc/self/ns/user")
		if err != nil {
			return err
		}
		hostNet, err := os.Readlink("/proc/self/ns/net")
		if err != nil {
			return err
		}
		var fds []*os.File
		defer func() {
			for _, f := range fds {
				f.Close()
			}
		}()
		refs := []string{}
		for i, k := range []string{"user", "net"} {
			link := path + "/ns/" + k
			ref, err := os.Readlink(link)
			if err != nil || ref == []string{hostUser, hostNet}[i] {
				return errors.New("distinct guest namespaces required")
			}
			f, err := os.Open(link)
			if err != nil {
				return errors.New("guest namespace descriptor unavailable")
			}
			fds = append(fds, f)
			fdref, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
			if err != nil || fdref != ref {
				return errors.New("guest namespace descriptor changed")
			}
			refs = append(refs, ref)
		}
		helper, err := pinnedNSHelper(p.HelperSHA256)
		if err != nil {
			return err
		}
		defer helper.Close()
		self, err := os.Open("/proc/self/exe")
		if err != nil {
			return err
		}
		defer self.Close()
		check := func() error {
			now, confirmed, err := e.boundState(ctx, want.ID, want.Bundle)
			if err != nil || now != state || !sameBinding(want, confirmed, "running") {
				return errors.New("guest binding changed")
			}
			for i, k := range []string{"user", "net"} {
				r, err := os.Readlink(path + "/ns/" + k)
				if err != nil || r != refs[i] {
					return errors.New("guest namespace changed")
				}
				h, err := os.Readlink("/proc/self/ns/" + k)
				if err != nil || h != []string{hostUser, hostNet}[i] {
					return errors.New("observer namespace changed")
				}
			}
			second, err := listener()
			if err != nil || second != first {
				return errors.New("guest listener changed")
			}
			return ctx.Err()
		}
		if err = check(); err != nil {
			return err
		}
		raw, err := json.Marshal(activeHealthInput{p, hostUser, hostNet, refs[0], refs[1], os.Geteuid(), os.Getegid()})
		if err != nil {
			return err
		}
		c, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutMS)*time.Millisecond+3*time.Second)
		defer cancel()
		// Pass both namespace FDs and executable FDs. Only fixed trusted code runs.
		cmd := exec.CommandContext(c, "/proc/self/fd/6", "--preserve-credentials", "--user=/proc/self/fd/3", "--net=/proc/self/fd/4", "--", "/proc/self/fd/5", "__active-health-child")
		cmd.ExtraFiles = []*os.File{fds[0], fds[1], self, helper}
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GODEBUG=netdns=go"}
		cmd.Stdin = bytes.NewReader(raw)
		out := &boundedOutput{}
		cmd.Stdout = out
		cmd.Stderr = io.Discard
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		cmd.WaitDelay = time.Second
		if err = cmd.Run(); err != nil || out.truncated || len(out.data) > 256 {
			return errors.New("private health observation unavailable")
		}
		var obs health.Observation
		dec := json.NewDecoder(bytes.NewReader(out.data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&obs); err != nil || dec.Decode(new(any)) != io.EOF || obs.ResponseVerified != (obs.StatusMatched && obs.BodyMatched) {
			return errors.New("invalid health child evidence")
		}
		if err = check(); err != nil {
			return err
		}
		result = obs
		return nil
	})
	return result, err
}

func dropHealthCapabilities() error {
	// Pure-Go, all-thread syscalls; unsupported runtimes fail closed.
	const prctl = uintptr(syscall.SYS_PRCTL)
	call := func(op, arg uintptr) syscall.Errno {
		_, _, e := syscall.AllThreadsSyscall6(prctl, op, arg, 0, 0, 0, 0)
		return e
	}
	if e := call(38, 1); e != 0 {
		return errors.New("no-new-privileges unavailable")
	}
	for i := uintptr(0); i < 64; i++ {
		if e := call(24, i); e != 0 && e != syscall.EINVAL {
			return errors.New("bounding capability drop unavailable")
		}
	}
	header := [2]uint32{0x20080522, 0}
	data := [6]uint32{}
	_, _, e := syscall.AllThreadsSyscall6(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header[0])), uintptr(unsafe.Pointer(&data[0])), 0, 0, 0, 0)
	runtime.KeepAlive(header)
	runtime.KeepAlive(data)
	if e != 0 {
		return errors.New("capability drop unavailable")
	}
	raw, e2 := os.ReadFile("/proc/self/status")
	if e2 != nil {
		return e2
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	if fields["NoNewPrivs"] != "1" {
		return errors.New("no-new-privileges unverified")
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		v, e := strconv.ParseUint(fields[k], 16, 64)
		if e != nil || v != 0 {
			return errors.New("zero capabilities unverified")
		}
	}
	return nil
}

// RunActiveHealthChild is a private, fixed protocol. It cannot select a
// namespace, execute guest code, change interfaces, or contact a nonloopback address.
func RunActiveHealthChild(in io.Reader, out io.Writer) error {
	raw, e := io.ReadAll(io.LimitReader(in, 2049))
	if e != nil || len(raw) > 2048 {
		return errors.New("invalid health child input")
	}
	var p activeHealthInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.CallerUID <= 0 || p.CallerGID <= 0 || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("invalid private health child")
	}
	expect, e := p.Request.expectation()
	if e != nil {
		return e
	}
	if !userNSPattern.MatchString(p.HostUser) || !userNSPattern.MatchString(p.GuestUser) || p.HostUser == p.GuestUser || p.HostNet == p.GuestNet {
		return errors.New("distinct namespaces required")
	}
	for _, n := range []string{p.HostNet, p.GuestNet} {
		if _, e = parseNetNamespace(n); e != nil {
			return e
		}
	}
	for i, k := range []string{"user", "net"} {
		want := []string{p.GuestUser, p.GuestNet}[i]
		got, e := os.Readlink("/proc/self/ns/" + k)
		if e != nil || got != want {
			return errors.New("health child namespace mismatch")
		}
		fd, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(i+3))
		if e != nil || fd != want {
			return errors.New("health child descriptor mismatch")
		}
	}
	for _, m := range []struct {
		name string
		id   int
	}{{"uid_map", p.CallerUID}, {"gid_map", p.CallerGID}} {
		b, e := os.ReadFile("/proc/self/" + m.name)
		f := strings.Fields(string(b))
		if e != nil || (len(f) != 3 && len(f) != 6) || f[0] != "0" || f[1] != strconv.Itoa(m.id) || f[2] != "1" {
			return errors.New("unexpected health child mapping")
		}
		if len(f) == 6 && (f[3] != "1000" || f[5] != "1") {
			return errors.New("unexpected delegated mapping")
		}
	}
	for fd := 3; fd <= 6; fd++ {
		syscall.Close(fd)
	}
	if e = dropHealthCapabilities(); e != nil {
		return e
	}
	interfaces, e := net.Interfaces()
	if e != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		return errors.New("private loopback required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), expect.Timeout)
	defer cancel()
	conn, e := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Request.Port)))
	if e != nil {
		return errors.New("private connection unavailable")
	}
	obs, e := health.Probe(ctx, conn, expect)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(obs)
}
