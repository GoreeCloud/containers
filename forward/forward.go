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
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/containers/network"
)

const (
	// MaxPorts is how many ports one container can offer.
	MaxPorts = 64
	// maxOpen limits the connections to one container at a time, so that one
	// busy port cannot use up what the engine needs.
	maxOpen     = 1024
	maxMessage  = 16 << 10
	dialLimit   = 5 * time.Second
	answerLimit = 10 * time.Second
)

type request struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Ports   []uint16 `json:"ports"` // one for each socket that comes along
}

// reach is where a container's ports are. Tests have no real network.
var reach = network.Address.IP

// Listen opens one address of this computer.
func Listen(addr netip.AddrPort) (*net.TCPListener, error) {
	l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	switch {
	case errors.Is(err, unix.EADDRINUSE):
		return nil, fmt.Errorf("%s is already in use on this computer", addr)
	case errors.Is(err, unix.EACCES):
		return nil, fmt.Errorf("port %d is reserved for administrators; use one from 1024 up", addr.Port())
	case errors.Is(err, unix.EADDRNOTAVAIL):
		return nil, fmt.Errorf("%s is not an address of this computer", addr.Addr())
	}
	return l, err
}

// Publish makes a container known until the process with this pid ends, and
// hands over the open sockets of its ports. ports[i] is where connections to
// from[i] go.
func Publish(ctx context.Context, socket, name string, pid int, at network.Address, from []*net.TCPListener, ports []uint16) error {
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
	b, err := json.Marshal(request{name, at.String(), ports})
	if err != nil {
		return err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unixpacket", socket)
	if err != nil {
		return fmt.Errorf("reach the engine: %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(answerLimit))
	if _, _, err := c.(*net.UnixConn).WriteMsgUnix(b, unix.UnixRights(fds...), nil); err != nil {
		return fmt.Errorf("tell the engine about the container: %w", err)
	}
	answer := make([]byte, maxMessage)
	n, err := c.Read(answer)
	if err != nil {
		return fmt.Errorf("tell the engine about the container: %w", err)
	}
	if s := string(answer[:n]); s != "ok" {
		return errors.New(s)
	}
	return nil
}

// Join makes a name known on a network until the returned function is called.
type Join func(name string, at network.Address) (leave func(), err error)

// Serve listens to the person's own commands until ctx ends. The socket's
// folder keeps everyone else out; the check below is a second lock.
func Serve(ctx context.Context, socket string, join Join) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	for {
		c, err := l.AcceptUnix()
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(answerLimit))
			answer := "ok"
			if err := receive(ctx, c, join); err != nil {
				answer = "the engine refused the container: " + err.Error()
			}
			c.Write([]byte(answer))
		}()
	}
}

func receive(ctx context.Context, c *net.UnixConn, join Join) (err error) {
	b := make([]byte, maxMessage)
	oob := make([]byte, unix.CmsgSpace(4*(MaxPorts+1)))
	n, oobn, flags, _, err := c.ReadMsgUnix(b, oob)
	if err != nil {
		return err
	}
	var files []*os.File
	defer func() {
		if err != nil {
			closeAll(files)
		}
	}()
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return err
	}
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return err
		}
		for _, fd := range fds {
			unix.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "port"))
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return errors.New("the request is too long")
	}
	if err := ownPeer(c); err != nil {
		return err
	}
	var r request
	if err := json.Unmarshal(b[:n], &r); err != nil {
		return err
	}
	if len(files) != len(r.Ports)+1 || r.Name == "" {
		return errors.New("the request is incomplete")
	}
	at, err := network.Parse(r.Address)
	if err != nil {
		return err
	}
	listeners := make([]net.Listener, len(r.Ports))
	for i, f := range files[1:] {
		if listeners[i], err = net.FileListener(f); err != nil {
			for _, l := range listeners[:i] {
				l.Close()
			}
			return fmt.Errorf("port %d: %w", r.Ports[i], err)
		}
	}
	leave, err := join(r.Name, at)
	if err != nil {
		for _, l := range listeners {
			l.Close()
		}
		return err
	}
	closeAll(files[1:]) // the listeners hold their own
	go func() {
		defer leave()
		serve(ctx, reach(at), r.Ports, listeners, files[0])
	}()
	return nil
}

func closeAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// ownPeer accepts only the person who runs the engine.
func ownPeer(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		return errors.Join(err, credErr)
	}
	if int(cred.Uid) != os.Getuid() {
		return errors.New("it came from another user")
	}
	return nil
}

// serve passes connections on until the container's process has ended.
func serve(ctx context.Context, target netip.Addr, ports []uint16, listeners []net.Listener, process *os.File) {
	defer process.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	free := make(chan struct{}, maxOpen)
	var accepting sync.WaitGroup
	for i, l := range listeners {
		context.AfterFunc(ctx, func() { l.Close() })
		to := net.JoinHostPort(target.String(), strconv.Itoa(int(ports[i])))
		accepting.Go(func() { accept(ctx, l, to, free) })
	}
	ended(ctx, process)
	cancel()
	accepting.Wait()
}

// ended returns when the process has. A pidfd becomes readable then, and
// unlike a number it can never come to mean another process.
func ended(ctx context.Context, process *os.File) {
	fds := []unix.PollFd{{Fd: int32(process.Fd()), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if n, err := unix.Poll(fds, 1000); n > 0 || err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
	}
}

func accept(ctx context.Context, l net.Listener, to string, free chan struct{}) {
	for {
		c, err := l.Accept()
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
				pass(ctx, c.(*net.TCPConn), to)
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
