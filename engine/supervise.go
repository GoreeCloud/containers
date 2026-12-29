package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/containers/forward"
	"github.com/GoreeCloud/containers/names"
)

// The engine starts in three steps, each a separate run of this program,
// because rights inside a user namespace only take effect on exec:
//
//	supervise  outside, in its own systemd unit; creates the namespaces
//	wait       inside, but with no IDs mapped yet; waits, then replaces itself
//	inside     root of the user namespace only; mounts, then runs containerd
//
// Next to them, outside, keep starts containers again; see lifecycle/restart.go.
// out runs one more program for each container that may go out to the
// internet; see the package internet.
const (
	CmdSupervise = "engine-supervise"
	CmdWait      = "engine-wait"
	CmdInside    = "engine-inside"
	CmdKeep      = "engine-keep"
	CmdOut       = "engine-out"
	CmdCarry     = "engine-carry"
)

// containerd's own default would also load /etc/containerd/conf.d, so imports
// is set even though it is empty.
const configTemplate = `version = 3
imports = []
root = %q
state = "/run/containerd/state"
disabled_plugins = ["io.containerd.nri.v1.nri"]

[grpc]
  address = %q
  uid = 0
  gid = 0
  max_recv_message_size = 16777216
  max_send_message_size = 16777216

[plugins."io.containerd.internal.v1.opt"]
  path = %q
`

// Supervise runs the engine until it is told to stop.
func Supervise(p Paths) error {
	if cs := p.Checks(); !Ready(cs) {
		return errors.New("this computer is not ready; run: gccontainers engine check")
	}
	if err := p.Prepare(); err != nil {
		return err
	}
	cfg := fmt.Sprintf(configTemplate, filepath.Join(p.Data, "containerd"), p.Socket(), filepath.Join(p.Data, "opt"))
	if err := os.WriteFile(p.Config(), []byte(cfg), 0o600); err != nil {
		return err
	}
	unit, err := ownCgroup()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The kernel ties Pdeathsig to the thread that started the child.
	runtime.LockOSThread()
	cmd := exec.Command(exe, CmdWait, "--engine-dir", p.Bin)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// Processes and limits cannot share a cgroup, so everything of ours moves
	// down one level before the limits are switched on for containers.
	err = startMapped(cmd, unix.CLONE_NEWUTS|unix.CLONE_NEWCGROUP, func(pid int) error {
		return delegate(unit, os.Getpid(), pid)
	})
	if err != nil {
		return err
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kept := make(chan struct{})
	go func() { defer close(kept); helper(ctx, exe, p, CmdKeep) }()
	still, end := context.WithCancel(context.Background())
	defer end()
	go helper(still, exe, p, CmdOut) // until every container has ended
	select {
	case err := <-done:
		return fmt.Errorf("the engine ended by itself: %v", err)
	case <-stop:
		// Programs in containers are asked to end while the engine still can.
		cancel()
		<-kept
		cmd.Process.Signal(syscall.SIGTERM)
		return <-done
	}
}

// helper runs a part of the engine as a program of its own, so that a fault in
// it cannot take the engine and every container down. When ctx ends it gets
// time to finish; the keeper ends all containers properly then.
func helper(ctx context.Context, exe string, p Paths, name string) {
	runtime.LockOSThread() // see Supervise
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, exe, name, "--engine-dir", p.Bin)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 20 * time.Second
		err := cmd.Run()
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "%s ended (%v); starting it again\n", name, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// startMapped starts cmd in namespaces of its own, with the person as root and
// their reserved IDs as everyone else. cmd must begin with CmdWait, which holds
// it until the IDs are mapped and before has run.
func startMapped(cmd *exec.Cmd, extra uintptr, before func(pid int) error) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer w.Close()
	// The ready pipe is always fd 3; preserve any private helper descriptors after it.
	cmd.ExtraFiles = append([]*os.File{r}, cmd.ExtraFiles...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWNET | unix.CLONE_NEWIPC | extra,
		Pdeathsig:  syscall.SIGKILL,
	}
	err = cmd.Start()
	r.Close()
	if err != nil {
		return fmt.Errorf("create namespaces: %w", err)
	}
	if err = mapIDs(cmd.Process.Pid); err == nil {
		if err = before(cmd.Process.Pid); err == nil {
			_, err = w.Write([]byte{1})
		}
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
	}
	return err
}

func ownCgroup() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	rel, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "0::")
	if !ok || strings.Contains(rel, "\n") {
		return "", errors.New("cgroup v2 is needed")
	}
	// Enabling controllers anywhere but in our own unit would affect others.
	if filepath.Base(rel) != Unit {
		return "", fmt.Errorf("the engine must run in its own unit, not in %s", rel)
	}
	return filepath.Join("/sys/fs/cgroup", rel), nil
}

func delegate(unit string, pids ...int) error {
	leaf := filepath.Join(unit, "engine")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		return err
	}
	for _, pid := range pids {
		if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0); err != nil {
			return fmt.Errorf("move into the engine cgroup: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(unit, "cgroup.subtree_control"), []byte("+cpu +memory +pids"), 0); err != nil {
		return fmt.Errorf("turn on resource limits: %w", err)
	}
	return nil
}

func mapIDs(pid int) error {
	s := host()
	for _, m := range []struct {
		helper, file string
		own          int
	}{{"newuidmap", "/etc/subuid", os.Getuid()}, {"newgidmap", "/etc/subgid", os.Getgid()}} {
		start, count, err := s.subRange(m.file)
		if err != nil {
			return err
		}
		// Inside 0 is the person themselves; 1 to 65535 come from their range.
		out, err := exec.Command(m.helper, strconv.Itoa(pid), "0", strconv.Itoa(m.own), "1",
			"1", strconv.Itoa(start), strconv.Itoa(count-1)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v: %s", m.helper, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Wait blocks until the IDs are mapped, then replaces itself so that the new
// program starts with rights inside the namespace. Without a next command that
// is the engine.
func Wait(p Paths, next ...string) error {
	f := os.NewFile(3, "ready")
	b := make([]byte, 1)
	if _, err := io.ReadFull(f, b); err != nil {
		return errors.New("the engine was not set up")
	}
	f.Close()
	if len(next) == 0 {
		next = []string{CmdInside}
	}
	return syscall.Exec("/proc/self/exe", append([]string{"gccontainers", "--engine-dir", p.Bin}, next...), os.Environ())
}

// Inside prepares the private view of the system and keeps containerd running.
func Inside(p Paths) error {
	if os.Getuid() != 0 || os.Getpid() == 1 {
		return errors.New("this command is started by the engine only")
	}
	if err := mounts(p); err != nil {
		return err
	}
	if err := isolateNetwork(); err != nil {
		return err
	}
	syscall.Umask(0o022) // see ARCHITECTURE.md: 077 would break images

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	known := names.New(ctx)
	go func() {
		if err := serveNames(ctx, p.Names(), known); err != nil {
			fmt.Fprintf(os.Stderr, "names of containers cannot be told: %v\n", err)
			os.Exit(1) // as below
		}
	}()
	go func() {
		if err := forward.Serve(ctx, p.Ports(), known.Add); err != nil {
			fmt.Fprintf(os.Stderr, "networks of containers cannot be served: %v\n", err)
			os.Exit(1) // systemd ends the unit; half an engine would mislead
		}
	}()
	wait := time.Second
	for {
		began := time.Now()
		err := runDaemon(ctx, p)
		if ctx.Err() != nil {
			return nil
		}
		fmt.Fprintf(os.Stderr, "containerd ended (%v); starting it again\n", err)
		if time.Since(began) > time.Minute {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

// isolateNetwork keeps the private networks apart. Linux starts a new network
// space with the computer's own IPv4 settings, and those pass packets on
// between networks as soon as, for example, Docker is installed.
func isolateNetwork() error {
	for _, f := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(f, []byte("0"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("keep networks apart: %w", err)
		}
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) != "0" {
			return fmt.Errorf("keep networks apart: %s did not change", f)
		}
	}
	return nil
}

func runDaemon(ctx context.Context, p Paths) error {
	log, err := openLog(p.EngineLog())
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, filepath.Join(p.Bin, "containerd"), "--config", p.Config())
	// Only our own runc and shim can be found, never the computer's.
	cmd.Env = []string{"PATH=" + p.Bin, "HOME=" + p.Data, "TMPDIR=/run/containerd"}
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	os.WriteFile(p.PID(), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	defer os.Remove(p.PID())
	return cmd.Wait()
}

func openLog(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Size() > 8<<20 {
		if err := os.Rename(path, path+".old"); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
}

func mounts(p Paths) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	// A fresh /run hides every other engine's socket. Our own directory is
	// opened first and put back through its descriptor.
	fd, err := unix.Open(p.Runtime, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755,size=64m"); err != nil {
		return fmt.Errorf("private /run: %w", err)
	}
	if err := os.MkdirAll("/run/containerd", 0o711); err != nil {
		return err
	}
	if _, err := os.Lstat(p.Runtime); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(p.Runtime, 0o700); err != nil {
			return err
		}
		if err := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", fd), p.Runtime, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("private runtime directory: %w", err)
		}
	}
	// Linux refuses to mount a file system straight on top of itself, so an
	// empty one goes in between.
	if err := unix.Mount("tmpfs", "/sys/fs/cgroup", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=755,size=4k"); err != nil {
		return fmt.Errorf("private cgroup view: %w", err)
	}
	if err := unix.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("private cgroup view: %w", err)
	}
	return nil
}
