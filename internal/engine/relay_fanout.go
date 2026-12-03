package engine

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/privatedns"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"syscall"
	"time"
)

func validFanout(routes []PolicyRelayEndpoint) bool {
	return len(routes) == 2 && routes[0].valid() && routes[1].valid() && routes[0].count() == 1 && routes[1].count() == 1 && routes[0].Alias != routes[1].Alias && routes[0].Service != routes[1].Service
}

type FanoutReport struct {
	ConnectionsCompleted       int  `json:"connectionsCompleted"`
	DistinctNamespacesVerified bool `json:"distinctNamespacesVerified"`
	DeploymentAuthorized       bool `json:"deploymentAuthorized"`
}

// RelayFanoutPreview is a finite synthetic exercise, not a Stack installer.
// The caller must independently validate exact policy edges and fixture roles.
func (e *Engine) RelayFanoutPreview(ctx context.Context, source InstanceBinding, targets []InstanceBinding, routes []PolicyRelayEndpoint, helperPin string) (r FanoutReport, err error) {
	if ctx == nil || os.Geteuid() == 0 || !e.lockMutations || len(targets) != 2 || !validFanout(routes) {
		return r, errors.New("exact nonroot fanout fixture required")
	}
	bindings := append([]InstanceBinding{source}, targets...)
	ids := []string{}
	seen := map[string]bool{}
	bundles := map[string]bool{}
	for _, b := range bindings {
		if seen[b.ID] || bundles[b.Bundle] {
			return r, errors.New("distinct runtime identities required")
		}
		seen[b.ID] = true
		bundles[b.Bundle] = true
		ids = append(ids, b.ID)
	}
	sort.Strings(ids)
	var locked func(int) error
	locked = func(i int) error {
		if i < len(ids) {
			return e.mutate(ctx, ids[i], func() error { return locked(i + 1) })
		}
		endpoints := []pairEndpoint{}
		defer func() {
			for _, v := range endpoints {
				for _, f := range v.files {
					f.Close()
				}
			}
		}()
		users, nets := map[string]bool{}, map[string]bool{}
		for i, b := range bindings {
			role := "client"
			var route *PolicyRelayEndpoint
			if i > 0 {
				role = "server"
				route = &routes[i-1]
			}
			v, err := e.pairEndpoint(ctx, b, role, route)
			if err != nil {
				return err
			}
			endpoints = append(endpoints, v)
			if users[v.input.GuestUser] || nets[v.input.GuestNet] {
				return errors.New("shared guest namespace")
			}
			users[v.input.GuestUser] = true
			nets[v.input.GuestNet] = true
		}
		endpoints[0].input.Fanout = routes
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
		left, right := []*os.File{}, []*os.File{}
		defer func() {
			for _, f := range append(left, right...) {
				f.Close()
			}
		}()
		for range routes {
			f, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			left = append(left, os.NewFile(uintptr(f[0]), "fanout-client"))
			right = append(right, os.NewFile(uintptr(f[1]), "fanout-target"))
		}
		c, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		commands := []*exec.Cmd{}
		outputs := []*boundedOutput{}
		for i, v := range endpoints {
			peer := left
			if i > 0 {
				peer = right[i-1 : i]
			}
			cmd, o, err := relayChildCommand(c, v, peer, self, helper)
			if err != nil {
				return err
			}
			commands = append(commands, cmd)
			outputs = append(outputs, o)
		}
		for _, v := range endpoints {
			if err = v.check(); err != nil {
				return err
			}
		}
		// Start targets first; source starts last with both private channels.
		done := make(chan error, 3)
		started := 0
		for _, i := range []int{1, 2, 0} {
			cmd := commands[i]
			if err = cmd.Start(); err != nil {
				cancel()
				for j := 0; j < started; j++ {
					<-done
				}
				return err
			}
			started++
			go func() { done <- cmd.Wait() }()
		}
		for _, f := range append(left, right...) {
			f.Close()
		}
		failed := false
		for range commands {
			if err := <-done; err != nil {
				failed = true
				cancel()
			}
		}
		if failed {
			return errors.New("bounded fanout failed")
		}
		for i, o := range outputs {
			want := "server-stream-complete\n"
			if i == 0 {
				want = "fanout-streams-complete\n"
			}
			if o.truncated || string(o.data) != want {
				return errors.New("fanout evidence mismatch")
			}
		}
		for _, v := range endpoints {
			if err = v.check(); err != nil {
				return err
			}
		}
		r = FanoutReport{2, true, false}
		return nil
	}
	err = locked(0)
	return r, err
}

// The common child verifier has entered the exact private source network
// namespace and dropped capabilities before this function opens any socket.
func runFanoutChild(routes []PolicyRelayEndpoint, channels []*net.UnixConn, deadline time.Time, out io.Writer) error {
	if !validFanout(routes) || len(channels) != 2 {
		return errors.New("invalid fanout")
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	listeners := []*net.TCPListener{}
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	view := map[string][]netip.Addr{}
	for _, r := range routes {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(r.Alias), Port: r.Port})
		if e != nil {
			return e
		}
		listeners = append(listeners, l)
		if e = l.SetDeadline(deadline); e != nil {
			return e
		}
		view[r.Service] = []netip.Addr{netip.MustParseAddr(r.Alias)}
	}
	dns, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1053})
	if e != nil {
		return e
	}
	defer dns.Close()
	if e = dns.SetDeadline(deadline); e != nil {
		return e
	}
	served := make(chan int, 1)
	go func() {
		count := 0
		defer func() { served <- count }()
		b := make([]byte, 513)
		for i := 0; i < 16; i++ {
			n, peer, e := dns.ReadFromUDP(b)
			if e != nil {
				return
			}
			if n > 512 || !peer.IP.IsLoopback() {
				continue
			}
			raw, _, _, e := privatedns.Resolve(view, b[:n])
			if e != nil {
				continue
			}
			if n, e = dns.WriteToUDP(raw, peer); e != nil || n != len(raw) {
				return
			}
			count++
		}
	}()
	results := make(chan error, 2)
	for i, l := range listeners {
		ch := channels[i]
		go func() {
			c, e := l.AcceptTCP()
			if e == nil {
				var v RelayStreamResult
				v, e = bridgeRelayStreams(ctx, c, ch, relayDirectionLimit, deadline)
				if e == nil && (v.ToTarget < 1 || v.ToClient < 1) {
					e = errors.New("empty stream")
				}
			}
			results <- e
		}()
	}
	failed := false
	for range listeners {
		if e := <-results; e != nil {
			failed = true
			cancel()
			for _, l := range listeners {
				l.Close()
			}
			for _, ch := range channels {
				ch.Close()
			}
		}
	}
	dns.Close()
	n := <-served
	if failed || n < 2 {
		return errors.New("incomplete fanout or DNS exchange")
	}
	_, e = io.WriteString(out, "fanout-streams-complete\n")
	return e
}
