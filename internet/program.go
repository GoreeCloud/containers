package internet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"

	"github.com/GoreeCloud/containers/handover"
	"github.com/GoreeCloud/containers/network"
)

type offer struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"` // its place on a private network
}

// Offer gives the container whose first process is pid a connection to the
// internet, for as long as that process runs. It is used inside the engine,
// after the container's own network space was made and before its program
// starts.
func Offer(ctx context.Context, socket, name string, pid int, address string) error {
	process, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("watch the container: %w", err)
	}
	defer unix.Close(process)
	device, err := network.Tunnel(pid, Device, Inside, Server, MTU)
	if err != nil {
		return err
	}
	defer device.Close()
	_, err = handover.Send(ctx, socket, offer{name, address}, int(device.Fd()), process)
	return err
}

// Manage keeps one program running for each container that may go out. It
// never looks at any traffic itself. When such a program fails, a new one
// takes over the same device, and the container only loses its open connections.
func Manage(ctx context.Context, socket string, run func(ctx context.Context, name, address string, device *os.File) error) error {
	return handover.Serve(ctx, socket, 2, func(b []byte, files []*os.File) ([]byte, error) {
		var o offer
		if err := json.Unmarshal(b, &o); err != nil {
			return nil, err
		}
		if len(files) != 2 || o.Name == "" {
			return nil, errors.New("the request is incomplete")
		}
		if o.Address != "" {
			if _, err := network.Parse(o.Address); err != nil {
				return nil, err
			}
		}
		go func() {
			defer handover.CloseAll(files)
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			go func() { handover.Ended(ctx, files[1]); cancel() }()
			for wait := time.Second; ; wait = min(2*wait, 30*time.Second) {
				began := time.Now()
				err := run(ctx, o.Name, o.Address, files[0])
				if ctx.Err() != nil {
					return
				}
				fmt.Fprintf(os.Stderr, "the internet connection of %s failed (%v); making a new one\n", o.Name, err)
				if time.Since(began) > time.Minute {
					wait = time.Second
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}()
		return nil, nil
	})
}

// Carry is the whole of the program that serves one container. device is what
// the container's packets come out of. private answers names of its private
// network and is nil without one.
func Carry(ctx context.Context, device *os.File, private func([]byte) []byte) error {
	// Otherwise a container could fill the person's log.
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	debug.SetMemoryLimit(256 << 20)
	debug.SetGCPercent(50)
	locked, err := lockDown()
	if err != nil {
		return err
	}
	if !locked {
		fmt.Fprintln(os.Stderr, "this kernel cannot keep files out of reach of the program that carries a container's traffic")
	}
	allow := (&rules{addresses: net.InterfaceAddrs}).allow
	l := &link{rules: allow, dial: (&net.Dialer{}).DialContext, names: &resolver{private: private, allow: allow, servers: ownServers}}
	return l.carry(ctx, device)
}
