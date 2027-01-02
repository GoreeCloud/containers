// Package forward tells the engine about a container that joined a network:
// under which name it can be found, and which of its ports are reachable from
// the computer.
//
// The person's own command opens the listening socket, so an address that is
// taken or not allowed is reported right away. The socket is then handed to
// the engine, which can reach the container. It is closed when the container
// ends, whatever ended it.
package forward

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/containers/handover"
	"github.com/GoreeCloud/containers/network"
)

const (
	// MaxPorts is how many ports one container can offer.
	MaxPorts = 64
	// maxOpen limits the connections to one container at a time, so that one
	// busy port cannot use up what the engine needs.
	maxOpen   = 1024
	dialLimit = 5 * time.Second
)

type request struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Ports   []uint16 `json:"ports"` // one for each socket that comes along
}

// reach is where a container's ports are. Tests have no real network.
var reach = network.Address.IP

// Socket is an open port of this computer.
type Socket interface {
	io.Closer
	File() (*os.File, error)
}

// Listen opens one address of this computer, for TCP or UDP.
func Listen(addr netip.AddrPort, udp bool) (Socket, error) {
	// Go would take 0.0.0.0 for every IPv6 address as well.
	family := "6"
	if addr.Addr().Is4() {
		family = "4"
	}
	var l Socket
	var err error
	name := addr.String()
	if udp {
		name += "/udp"
		var c *net.UDPConn
		if c, err = net.ListenUDP("udp"+family, net.UDPAddrFromAddrPort(addr)); err == nil {
			c.SetReadBuffer(waiting) // stays with the socket when it is handed over
			l = c
		}
	} else {
		l, err = net.ListenTCP("tcp"+family, net.TCPAddrFromAddrPort(addr))
	}
	switch {
	case err == nil:
		return l, nil
	case errors.Is(err, unix.EADDRINUSE):
		return nil, fmt.Errorf("%s is already in use on this computer", name)
	case errors.Is(err, unix.EACCES):
		return nil, fmt.Errorf("port %d is reserved for administrators; use one from 1024 up", addr.Port())
	case errors.Is(err, unix.EADDRNOTAVAIL):
		return nil, fmt.Errorf("%s is not an address of this computer", addr.Addr())
	}
	return nil, err
}

// Publish makes a container known until the process with this pid ends, and
// hands over the open sockets of its ports. ports[i] is where everything that
// reaches from[i] goes.
func Publish(ctx context.Context, socket, name string, pid int, at network.Address, from []Socket, ports []uint16) error {
	if len(from) != len(ports) || len(ports) > MaxPorts {
		return errors.New("each port needs one socket")
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("watch the container: %w", err)
	}
	defer unix.Close(pidfd)
	fds := []int{pidfd}
	for _, l := range from {
		f, err := l.File()
		if err != nil {
			return err
		}
		defer f.Close()
		fds = append(fds, int(f.Fd()))
	}
	if _, err := handover.Send(ctx, socket, request{name, at.String(), ports}, fds...); err != nil {
		return fmt.Errorf("tell the engine about the container: %w", err)
	}
	return nil
}

// Join makes a name known on a network until the returned function is called.
type Join func(name string, at network.Address) (leave func(), err error)

// Serve listens to the person's own commands until ctx ends.
func Serve(ctx context.Context, socket string, join Join) error {
	return handover.Serve(ctx, socket, MaxPorts+1, func(b []byte, files []*os.File) ([]byte, error) {
		if err := receive(ctx, b, files, join); err != nil {
			return nil, fmt.Errorf("the engine refused the container: %w", err)
		}
		return nil, nil
	})
}

func receive(ctx context.Context, b []byte, files []*os.File, join Join) error {
	var r request
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	if len(files) != len(r.Ports)+1 || r.Name == "" {
		return errors.New("the request is incomplete")
	}
	at, err := network.Parse(r.Address)
	if err != nil {
		return err
	}
	sockets := make([]Socket, len(r.Ports))
	for i, f := range files[1:] {
		if sockets[i], err = taken(f); err != nil {
			closeAll(sockets[:i])
			return fmt.Errorf("port %d: %w", r.Ports[i], err)
		}
	}
	leave, err := join(r.Name, at)
	if err != nil {
		closeAll(sockets)
		return err
	}
	handover.CloseAll(files[1:]) // the sockets are copies
	go func() {
		defer leave()
		serve(ctx, reach(at), r.Ports, sockets, files[0])
	}()
	return nil
}

// taken makes a copy of a socket that was handed over. The socket itself says
// what it is, so nobody can be mistaken about it.
func taken(f *os.File) (Socket, error) {
	kind, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return nil, err
	}
	var c io.Closer
	switch kind {
	case unix.SOCK_STREAM:
		if c, err = net.FileListener(f); err != nil {
			return nil, err
		} else if l, ok := c.(*net.TCPListener); ok {
			return l, nil
		}
	case unix.SOCK_DGRAM:
		if c, err = net.FilePacketConn(f); err != nil {
			return nil, err
		} else if l, ok := c.(*net.UDPConn); ok {
			if err := tellUsed(l); err != nil {
				l.Close()
				return nil, err
			}
			return l, nil
		}
	default:
		return nil, errors.New("neither TCP nor UDP")
	}
	c.Close()
	return nil, errors.New("neither TCP nor UDP")
}

func closeAll(sockets []Socket) {
	for _, l := range sockets {
		l.Close()
	}
}

// serve passes everything on until the container's process has ended.
func serve(ctx context.Context, target netip.Addr, ports []uint16, sockets []Socket, process *os.File) {
	defer process.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	free := make(chan struct{}, maxOpen)
	talks := newTalks()
	var accepting sync.WaitGroup
	for i, l := range sockets {
		context.AfterFunc(ctx, func() { l.Close() })
		to := netip.AddrPortFrom(target, ports[i])
		switch l := l.(type) {
		case *net.TCPListener:
			accepting.Go(func() { accept(ctx, l, to.String(), free) })
		case *net.UDPConn:
			accepting.Go(func() { talks.listen(ctx, l, to) })
		}
	}
	handover.Ended(ctx, process)
	cancel()
	accepting.Wait()
	talks.end()
}

func accept(ctx context.Context, l *net.TCPListener, to string, free chan struct{}) {
	for {
		c, err := l.AcceptTCP()
		if ctx.Err() != nil {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond) // out of open files, most likely
			continue
		}
		select {
		case free <- struct{}{}:
			go func() {
				defer func() { <-free }()
				pass(ctx, c, to)
			}()
		default:
			c.Close()
		}
	}
}

func pass(ctx context.Context, from *net.TCPConn, to string) {
	defer from.Close()
	d := net.Dialer{Timeout: dialLimit}
	c, err := d.DialContext(ctx, "tcp4", to)
	if err != nil {
		from.SetLinger(0) // the caller sees a refusal, not an empty answer
		return
	}
	into := c.(*net.TCPConn)
	defer into.Close()
	stop := context.AfterFunc(ctx, func() { from.Close(); into.Close() })
	defer stop()
	var both sync.WaitGroup
	one := func(dst, src *net.TCPConn) {
		// Each direction ends by itself, so that "I have said everything" is
		// passed on while the answer still comes.
		if _, err := io.Copy(dst, src); err != nil {
			from.Close()
			into.Close()
			return
		}
		dst.CloseWrite()
	}
	both.Go(func() { one(into, from) })
	both.Go(func() { one(from, into) })
	both.Wait()
}
