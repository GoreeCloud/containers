package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Active reports whether the engine's unit is running.
func Active() bool {
	return exec.Command("systemctl", "--user", "is-active", "--quiet", Unit).Run() == nil
}

// Start launches the engine in its own systemd user unit. The answer says
// whether anything changed.
func Start(p Paths, ready func() error) (bool, error) {
	if Active() {
		return false, waitReady(ready)
	}
	if err := p.Prepare(); err != nil {
		return false, err
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	// One that failed may be waiting to be started again.
	exec.Command("systemctl", "--user", "stop", "--quiet", Unit).Run()
	exec.Command("systemctl", "--user", "reset-failed", "--quiet", Unit).Run()
	args := []string{"--user", "--quiet", "--collect", "--unit=" + Unit,
		"--description=GoreeCloud Containers engine",
		"-p", "Type=exec", "-p", "Delegate=yes", "-p", "KillMode=mixed", "-p", "TimeoutStopSec=45",
		"-p", "Restart=on-failure", "-p", "RestartSec=2", "-p", "StartLimitIntervalSec=300", "-p", "StartLimitBurst=5",
		// One container running out of memory must not take the rest with it.
		"-p", "OOMPolicy=continue",
	}
	for _, k := range []string{"XDG_RUNTIME_DIR", "XDG_DATA_HOME", "HOME", "PATH"} {
		if v := os.Getenv(k); v != "" {
			args = append(args, "--setenv="+k+"="+v)
		}
	}
	args = append(args, "--", exe, CmdSupervise, "--engine-dir", p.Bin)
	if out, err := exec.Command("systemd-run", args...).CombinedOutput(); err != nil {
		return false, fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if err := waitReady(ready); err != nil {
		exec.Command("systemctl", "--user", "stop", "--quiet", Unit).Run()
		return false, err
	}
	return true, nil
}

func waitReady(ready func() error) error {
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if err = ready(); err == nil {
			return nil
		}
		if !Active() {
			return errors.New("the engine stopped while starting; see: journalctl --user -u " + Unit)
		}
	}
	return fmt.Errorf("the engine did not answer in time: %w", err)
}

// Stop ends the engine and everything still running in it.
func Stop() (bool, error) {
	if !Active() {
		return false, nil
	}
	if out, err := exec.Command("systemctl", "--user", "stop", Unit).CombinedOutput(); err != nil {
		return false, fmt.Errorf("systemctl: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

// WithLock stops two commands from changing containers at the same time.
func WithLock(ctx context.Context, p Paths, do func() error) error {
	f, err := os.OpenFile(p.Lock(), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(end) {
			return fmt.Errorf("another gccontainers command is still working: %w", err)
		}
	}
	return do()
}
