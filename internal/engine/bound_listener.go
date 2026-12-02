package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Only an exact IPv4 loopback listener is admitted. Its inode is internal
// evidence, not exposed to the caller, and does not identify its owner.
func parseLoopbackListener(raw string, port int) (uint64, error) {
	if port < 1024 || port > 65535 {
		return 0, errors.New("unprivileged TCP port required")
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) == 0 || len(lines) > 1025 {
		return 0, errors.New("bounded TCP observation required")
	}
	header := strings.Fields(lines[0])
	if len(header) < 4 || header[0] != "sl" || header[1] != "local_address" || header[2] != "rem_address" || header[3] != "st" {
		return 0, errors.New("invalid TCP observation header")
	}
	want := fmt.Sprintf("0100007F:%04X", port)
	suffix := fmt.Sprintf(":%04X", port)
	var inode uint64
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 10 || len(f[1]) != 13 || len(f[2]) != 13 || len(f[3]) != 2 {
			return 0, errors.New("invalid TCP observation row")
		}
		for _, a := range []string{f[1], f[2]} {
			if a[8] != ':' {
				return 0, errors.New("invalid TCP endpoint")
			}
			if _, e := strconv.ParseUint(a[:8], 16, 32); e != nil {
				return 0, errors.New("invalid TCP address")
			}
			if _, e := strconv.ParseUint(a[9:], 16, 16); e != nil {
				return 0, errors.New("invalid TCP port")
			}
		}
		if _, e := strconv.ParseUint(f[3], 16, 8); e != nil {
			return 0, errors.New("invalid TCP state")
		}
		if f[3] != "0A" || !strings.HasSuffix(f[1], suffix) {
			continue
		}
		if f[1] != want || f[2] != "00000000:0000" || inode != 0 {
			return 0, errors.New("unexpected or ambiguous requested listener")
		}
		n, e := strconv.ParseUint(f[9], 10, 64)
		if e != nil || n == 0 {
			return 0, errors.New("listener identity unavailable")
		}
		inode = n
	}
	return inode, nil
}

// ObserveBoundListener is passive, limited to an existing receipt-bound
// process and its loopback-only namespace. It does not connect or execute
// a command, and cannot establish application readiness or socket ownership.
func (e *Engine) ObserveBoundListener(ctx context.Context, want InstanceBinding, port int) (bool, error) {
	if port < 1024 || port > 65535 {
		return false, errors.New("unprivileged TCP port required")
	}
	var observed bool
	err := e.mutate(ctx, want.ID, func() error {
		state, b, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || state.Status != "running" || !sameBinding(want, b, "running") {
			return errors.New("live reviewed binding required")
		}
		proc, err := os.OpenRoot("/proc/" + strconv.FormatInt(state.PID, 10))
		if err != nil {
			return errors.New("bound TCP observation unavailable")
		}
		defer proc.Close()
		read := func() (uint64, error) {
			raw, e := boundedKernelRead(proc, "net/dev")
			if e != nil {
				return 0, errors.New("interface observation unavailable")
			}
			net, e := parseNetDevices(raw)
			if e != nil || !net.LoopbackOnly {
				return 0, errors.New("loopback-only interface observation required")
			}
			tcp, e := boundedKernelRead(proc, "net/tcp")
			if e != nil {
				return 0, errors.New("TCP observation unavailable")
			}
			return parseLoopbackListener(tcp, port)
		}
		first, err := read()
		if err != nil {
			return err
		}
		second, err := read()
		if err != nil || first != second {
			return errors.New("listener observation changed or unavailable")
		}
		after, confirmed, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || after != state || !sameBinding(want, confirmed, "running") {
			return errors.New("runtime binding changed during listener observation")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		observed = first != 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return observed, nil
}
