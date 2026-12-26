package engine

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/containers/handover"
	"github.com/GoreeCloud/containers/internet"
	"github.com/GoreeCloud/containers/names"
	"github.com/GoreeCloud/containers/network"
)

// Out starts a program for each container that may go out to the internet.
func Out(p Paths) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return internet.Manage(ctx, p.Out(), func(ctx context.Context, name, address string, device *os.File) error {
		runtime.LockOSThread() // see Supervise
		defer runtime.UnlockOSThread()
		cmd := exec.CommandContext(ctx, exe, CmdCarry, "--engine-dir", p.Bin, name, address)
		cmd.ExtraFiles = []*os.File{device}
		cmd.Stderr = os.Stderr
		cmd.Env = []string{"XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"), "HOME=/"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		return cmd.Run()
	})
}

type nameQuestion struct {
	Address string `json:"address"`
	Query   []byte `json:"query"`
}

// Carry carries the traffic of one container. Its name is only an argument so
// that a person can tell these programs apart.
func Carry(p Paths, address string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := unix.SetNonblock(3, true); err != nil {
		return err
	}
	unix.CloseOnExec(3)
	var private func([]byte) []byte
	if address != "" {
		private = func(q []byte) []byte {
			out, err := handover.Send(ctx, p.Names(), nameQuestion{address, q})
			if err != nil {
				return nil
			}
			return out
		}
	}
	return internet.Carry(ctx, os.NewFile(3, "device"), private)
}

func serveNames(ctx context.Context, socket string, known *names.Server) error {
	return handover.Serve(ctx, socket, 0, func(b []byte, _ []*os.File) ([]byte, error) {
		var q nameQuestion
		if err := json.Unmarshal(b, &q); err != nil {
			return nil, err
		}
		at, err := network.Parse(q.Address)
		if err != nil {
			return nil, err
		}
		return known.Ask(at, q.Query), nil
	})
}
