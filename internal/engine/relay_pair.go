package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/internal/bundle"
)

var relayServiceName = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")

const pairRequest = "goreecloud-private-peer-request"
const pairResponse = "goreecloud-private-peer-response"
const pairAck = "goreecloud-private-peer-ack"
const pairConfirmed = "goreecloud-private-peer-confirmed"

type PairRelayReport struct {
	RequestDelivered           bool `json:"requestDelivered"`
	ResponseDelivered          bool `json:"responseDelivered"`
	ClientAcknowledged         bool `json:"clientAcknowledged"`
	SeparateNamespacesVerified bool `json:"separateNamespacesVerified"`
	DeploymentAuthorized       bool `json:"deploymentAuthorized"`
}
type PolicyRelayEndpoint struct {
	Connections int
	Alias       string
	Port        int
	Service     string
}

func (p PolicyRelayEndpoint) count() int {
	if p.Connections == 2 {
		return 2
	}
	return 1
}
func (p PolicyRelayEndpoint) valid() bool {
	ip, e := netip.ParseAddr(p.Alias)
	if p.Connections < 0 || p.Connections > 2 || e != nil || !ip.Is4() || p.Port < 1024 || p.Port > 65535 || p.Port == 1053 || len(p.Service) < 1 || len(p.Service) > 31 {
		return false
	}
	a := ip.As4()
	return a[0] == 127 && a[1] == 77 && a[2] == 0 && a[3] >= 1 && a[3] <= 32 && relayServiceName.MatchString(p.Service)
}

type pairInput struct {
	Fanout                                       []PolicyRelayEndpoint `json:",omitempty"`
	Route                                        *PolicyRelayEndpoint  `json:",omitempty"`
	Role, HostUser, HostNet, GuestUser, GuestNet string
	CallerUID, CallerGID                         int
}
type pairEndpoint struct {
	input pairInput
	files []*os.File
	check func() error
}

func (e *Engine) pairEndpoint(ctx context.Context, b InstanceBinding, role string, route *PolicyRelayEndpoint) (v pairEndpoint, err error) {
	defer func() {
		if err != nil {
			for _, f := range v.files {
				f.Close()
			}
		}
	}()
	s, err := bundle.Load(b.Bundle)
	if err != nil {
		return v, err
	}
	if err = bundle.RequireSingleCallerMapping(s, uint32(os.Geteuid()), uint32(os.Getegid())); err != nil {
		return v, err
	}
	state, got, err := e.boundState(ctx, b.ID, b.Bundle)
	if err != nil || state.Status != "running" || !sameBinding(b, got, "running") {
		return v, errors.New("exact running binding required")
	}
	p := "/proc/" + strconv.FormatInt(state.PID, 10)
	v.input.Role = role
	v.input.Route = route
	v.input.CallerUID = os.Geteuid()
	v.input.CallerGID = os.Getegid()
	var host, guest []string
	for _, k := range []string{"user", "net"} {
		h, err := os.Readlink("/proc/self/ns/" + k)
		if err != nil {
			return v, err
		}
		g, err := os.Readlink(p + "/ns/" + k)
		if err != nil || h == g {
			return v, errors.New("distinct namespace required")
		}
		f, err := os.Open(p + "/ns/" + k)
		if err != nil {
			return v, err
		}
		v.files = append(v.files, f)
		fd, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
		if err != nil || fd != g {
			return v, errors.New("namespace descriptor mismatch")
		}
		host = append(host, h)
		guest = append(guest, g)
	}
	v.input.HostUser = host[0]
	v.input.HostNet = host[1]
	v.input.GuestUser = guest[0]
	v.input.GuestNet = guest[1]
	var targetListener uint64
	v.check = func() error {
		now, got, err := e.boundState(ctx, b.ID, b.Bundle)
		if err != nil || now != state || !sameBinding(b, got, "running") {
			return errors.New("pair generation changed")
		}
		for i, k := range []string{"user", "net"} {
			h, err := os.Readlink("/proc/self/ns/" + k)
			if err != nil || h != host[i] {
				return errors.New("observer namespace changed")
			}
			g, err := os.Readlink(p + "/ns/" + k)
			if err != nil || g != guest[i] {
				return errors.New("guest namespace changed")
			}
		}
		proc, err := os.OpenRoot(p)
		if err != nil {
			return err
		}
		defer proc.Close()
		raw, err := boundedKernelRead(proc, "status")
		if err != nil {
			return err
		}
		if _, err = observeDelegatedStatus(raw, uint32(os.Geteuid()), uint32(os.Getegid())); err != nil {
			return err
		}
		raw, err = boundedKernelRead(proc, "net/dev")
		if err != nil {
			return err
		}
		n, err := parseNetDevices(raw)
		if err != nil || !n.LoopbackOnly {
			return errors.New("only private loopback allowed")
		}
		if role == "server" {
			raw, err := boundedKernelRead(proc, "net/tcp")
			if err != nil {
				return err
			}
			port := 15432
			if route != nil {
				port = route.Port
			}
			inode, err := parseLoopbackListener(raw, port)
			if err != nil || inode == 0 {
				return errors.New("exact target listener required")
			}
			if targetListener != 0 && targetListener != inode {
				return errors.New("target listener changed")
			}
			targetListener = inode
		}
		return ctx.Err()
	}
	return v, v.check()
}

// RelayPairPreview proves a fixed, bounded exchange between two separately
// confined native guests. No routing table, DNS, host listener or generic proxy.
func (e *Engine) RelayPairPreview(ctx context.Context, source, target InstanceBinding, helperPin string) (r PairRelayReport, err error) {
	return e.relayPair(ctx, source, target, helperPin, nil)
}

// RelayPolicyPairPreview is restricted to the caller's already validated
// single-edge fixture. It does not authorize a route or a Stack by itself.
func (e *Engine) RelayPolicyPairPreview(ctx context.Context, source, target InstanceBinding, helperPin string, route PolicyRelayEndpoint) (PairRelayReport, error) {
	if !route.valid() {
		return PairRelayReport{}, errors.New("invalid isolated policy relay endpoint")
	}
	return e.relayPair(ctx, source, target, helperPin, &route)
}
func (e *Engine) relayPair(ctx context.Context, source, target InstanceBinding, helperPin string, route *PolicyRelayEndpoint) (r PairRelayReport, err error) {
	if ctx == nil || os.Geteuid() == 0 || !e.lockMutations || source.ID == target.ID || source.Bundle == target.Bundle {
		return r, errors.New("distinct nonroot reviewed guests required")
	}
	first, second := source.ID, target.ID
	if first > second {
		first, second = second, first
	}
	err = e.mutate(ctx, first, func() error {
		return e.mutate(ctx, second, func() error {
			a, err := e.pairEndpoint(ctx, source, "client", route)
			if err != nil {
				return err
			}
			defer func() {
				for _, f := range a.files {
					f.Close()
				}
			}()
			b, err := e.pairEndpoint(ctx, target, "server", route)
			if err != nil {
				return err
			}
			defer func() {
				for _, f := range b.files {
					f.Close()
				}
			}()
			if a.input.GuestUser == b.input.GuestUser || a.input.GuestNet == b.input.GuestNet {
				return errors.New("pair shares namespaces")
			}
			helper, err := pinnedNSHelper(helperPin)
			if err != nil {
				return err
			}
			defer helper.Close()
			self, err := os.Open("/proc/self/exe")
			if err != nil {
				return err
			}
			defer self.Close()
			count := 1
			if route != nil {
				count = route.count()
			}
			var left, right []*os.File
			defer func() {
				for _, f := range append(left, right...) {
					f.Close()
				}
			}()
			for i := 0; i < count; i++ {
				fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
				if err != nil {
					return err
				}
				left = append(left, os.NewFile(uintptr(fds[0]), "pair-left"))
				right = append(right, os.NewFile(uintptr(fds[1]), "pair-right"))
			}
			c, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()

			x, xo, err := relayChildCommand(c, a, left, self, helper)
			if err != nil {
				return err
			}
			y, yo, err := relayChildCommand(c, b, right, self, helper)
			if err != nil {
				return err
			}
			if err = a.check(); err != nil {
				return err
			}
			if err = b.check(); err != nil {
				return err
			}
			if err = y.Start(); err != nil {
				return err
			}
			if err = x.Start(); err != nil {
				cancel()
				_ = y.Wait()
				return err
			}
			for _, f := range append(left, right...) {
				f.Close()
			}
			done := make(chan error, 2)
			go func() { done <- x.Wait() }()
			go func() { done <- y.Wait() }()
			one := <-done
			if one != nil {
				cancel()
			}
			two := <-done
			clientEvidence, serverEvidence := "client-acknowledged\n", "server-exchanged\n"
			if route != nil {
				clientEvidence = "client-stream-complete\n"
				serverEvidence = "server-stream-complete\n"
			}
			if one != nil || two != nil || xo.truncated || yo.truncated || string(xo.data) != clientEvidence || string(yo.data) != serverEvidence {
				return errors.New("bounded peer exchange failed")
			}
			if err = a.check(); err != nil {
				return err
			}
			if err = b.check(); err != nil {
				return err
			}
			r = PairRelayReport{true, true, route == nil, true, false}
			return nil
		})
	})
	return r, err
}
func pairRead(c net.Conn, want string) error {
	b := make([]byte, len(want))
	if _, e := io.ReadFull(c, b); e != nil || string(b) != want {
		return errors.New("peer payload mismatch")
	}
	return nil
}
func pairWrite(c net.Conn, v string) error {
	n, e := io.WriteString(c, v)
	if e != nil || n != len(v) {
		return errors.New("peer write incomplete")
	}
	return nil
}
func RunRelayPairChild(in io.Reader, out io.Writer) error {
	raw, e := io.ReadAll(io.LimitReader(in, 2049))
	if e != nil || len(raw) > 2048 {
		return errors.New("invalid relay child input")
	}
	var p pairInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || (p.Role != "client" && p.Role != "server") || p.CallerUID <= 0 || p.CallerGID <= 0 || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("invalid relay child")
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
			return errors.New("wrong relay namespace")
		}
		fd, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(i+3))
		if e != nil || fd != want {
			return errors.New("wrong relay descriptor")
		}
	}
	for _, m := range []struct {
		name string
		id   int
	}{{"uid_map", p.CallerUID}, {"gid_map", p.CallerGID}} {
		b, e := os.ReadFile("/proc/self/" + m.name)
		f := strings.Fields(string(b))
		if e != nil || len(f) != 3 || f[0] != "0" || f[1] != strconv.Itoa(m.id) || f[2] != "1" {
			return errors.New("single caller mapping required")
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
	f := os.NewFile(7, "pair-peer")
	if f == nil {
		return errors.New("relay channel unavailable")
	}
	channel, e := net.FileConn(f)
	f.Close()
	if e != nil {
		return e
	}
	defer channel.Close()
	if _, ok := channel.(*net.UnixConn); !ok {
		return errors.New("private Unix channel required")
	}
	deadline := time.Now().Add(8 * time.Second)
	if e = channel.SetDeadline(deadline); e != nil {
		return e
	}
	if len(p.Fanout) != 0 {
		return errors.New("unqualified fanout child disabled")
	}

	if p.Route != nil {
		if !p.Route.valid() {
			return errors.New("invalid child route")
		}
		channels := []*net.UnixConn{channel.(*net.UnixConn)}
		if p.Route.count() == 2 {
			f := os.NewFile(8, "second-peer")
			if f == nil {
				return errors.New("second channel unavailable")
			}
			c, e := net.FileConn(f)
			f.Close()
			if e != nil {
				return e
			}
			defer c.Close()
			u, ok := c.(*net.UnixConn)
			if !ok {
				return errors.New("second Unix channel required")
			}
			channels = append(channels, u)
		}
		return runPolicyRelayChild(p, channels, deadline, out)
	}
	if p.Role == "server" {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		target, e := (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.1:15432")
		if e != nil {
			return e
		}
		defer target.Close()
		if e = target.SetDeadline(deadline); e != nil {
			return e
		}
		if e = pairRead(channel, pairRequest); e != nil {
			return e
		}
		if e = pairWrite(target, pairRequest); e != nil {
			return e
		}
		if e = pairRead(target, pairResponse); e != nil {
			return e
		}
		if e = pairWrite(channel, pairResponse); e != nil {
			return e
		}
		if e = pairRead(channel, pairAck); e != nil {
			return e
		}
		if e = pairWrite(target, pairAck); e != nil {
			return e
		}
		if e = pairRead(target, pairConfirmed); e != nil {
			return e
		}
		if e = pairWrite(channel, pairConfirmed); e != nil {
			return e
		}

		_, e = io.WriteString(out, "server-exchanged\n")
		return e
	}
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 15434})
	if e != nil {
		return e
	}
	defer l.Close()
	if e = l.SetDeadline(deadline); e != nil {
		return e
	}
	source, e := l.AcceptTCP()
	if e != nil {
		return e
	}
	defer source.Close()
	if e = source.SetDeadline(deadline); e != nil {
		return e
	}
	if e = pairRead(source, pairRequest); e != nil {
		return e
	}
	if e = pairWrite(channel, pairRequest); e != nil {
		return e
	}
	if e = pairRead(channel, pairResponse); e != nil {
		return e
	}
	if e = pairWrite(source, pairResponse); e != nil {
		return e
	}
	if e = pairRead(source, pairAck); e != nil {
		return e
	}
	if e = pairWrite(channel, pairAck); e != nil {
		return e
	}
	if e = pairRead(channel, pairConfirmed); e != nil {
		return e
	}
	if e = pairWrite(source, pairConfirmed); e != nil {
		return e
	}

	_, e = io.WriteString(out, "client-acknowledged\n")
	return e
}

func relayChildCommand(c context.Context, v pairEndpoint, peer []*os.File, self, helper *os.File) (*exec.Cmd, *boundedOutput, error) {
	raw, err := json.Marshal(v.input)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(c, "/proc/self/fd/6", "--preserve-credentials", "--user=/proc/self/fd/3", "--net=/proc/self/fd/4", "--", "/proc/self/fd/5", "__relay-pair-child")
	cmd.ExtraFiles = append([]*os.File{v.files[0], v.files[1], self, helper}, peer...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GODEBUG=netdns=go"}
	cmd.Stdin = bytes.NewReader(raw)
	out := &boundedOutput{}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	return cmd, out, nil

}
