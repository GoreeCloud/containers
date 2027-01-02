package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"

	"github.com/GoreeCloud/containers/forward"
	"github.com/GoreeCloud/containers/internet"
	"github.com/GoreeCloud/containers/network"
	"github.com/GoreeCloud/containers/workload"
)

// planPorts tries every port and lets go again, so that a plan can say which
// ones are taken. A container that already runs holds its own.
func planPorts(p Plan, bad func(string, string)) {
	if !p.Runnable() || p.Action == "nothing; it is already running" {
		return
	}
	var open []forward.Socket
	defer func() { closeAll(open) }()
	for i, x := range p.Workload.Ports {
		l, err := listenOne(x)
		if err != nil {
			bad(fmt.Sprintf("ports[%d]", i), err.Error())
			continue
		}
		open = append(open, l)
	}
}

// suffix is how images and people mark a UDP port.
func suffix(p workload.Port) string {
	if p.UDP() {
		return "/udp"
	}
	return ""
}

func listenOne(p workload.Port) (forward.Socket, error) {
	a, err := netip.ParseAddr(p.Address)
	if err != nil {
		return nil, err
	}
	return forward.Listen(netip.AddrPortFrom(a, p.Host), p.UDP())
}

func listen(ports []workload.Port) ([]forward.Socket, error) {
	var open []forward.Socket
	for _, p := range ports {
		l, err := listenOne(p)
		if err != nil {
			return open, err
		}
		open = append(open, l)
	}
	return open, nil
}

func closeAll(open []forward.Socket) {
	for _, l := range open {
		l.Close()
	}
}

// giveAddress finds a free address on the container's network. What is taken
// is read from the containers themselves, so nothing can get out of step.
func (c *Client) giveAddress(ctx context.Context, p *Plan, labels map[string]string) error {
	w := p.Workload
	if !w.Networked() {
		return nil
	}
	all, err := c.c.Containers(ctx)
	if err != nil {
		return err
	}
	var members []network.Member
	for _, x := range all {
		l, err := x.Labels(ctx)
		if errdefs.IsNotFound(err) {
			continue
		} else if err != nil {
			return err
		}
		if l[labelManaged] != managedValue || l[labelNetwork] == "" {
			continue
		}
		a, err := network.Parse(l[network.Annotation])
		if err != nil {
			return fmt.Errorf("%s: %w", x.ID(), err)
		}
		members = append(members, network.Member{Network: l[labelNetwork], Address: a})
	}
	if p.address, err = network.Allocate(w.Network, members); err != nil {
		return err
	}
	labels[labelNetwork] = w.Network
	labels[network.Annotation] = p.address.String()
	if len(w.Ports) > 0 {
		b, err := json.Marshal(w.Ports)
		if err != nil {
			return err
		}
		labels[labelPorts] = string(b)
	}
	return nil
}

// etcFiles are the settings files that a container is given. One that brings
// its own /etc on a volume keeps that.
func etcFiles(w workload.Workload) []string {
	files := []string{"hosts"}
	if w.Networked() || w.Internet {
		files = append(files, "resolv.conf")
	}
	return slices.DeleteFunc(files, func(f string) bool {
		return slices.ContainsFunc(w.Volumes, func(v workload.Volume) bool { return v.Path == "/etc" || v.Path == "/etc/"+f })
	})
}

func (c *Client) etc(name string) string { return filepath.Join(c.host.Etc, name) }

// writeEtc is done at every start, so nothing depends on what was there.
func (c *Client) writeEtc(ctx context.Context, x containerd.Container) error {
	l, err := x.Labels(ctx)
	if err != nil {
		return err
	}
	own, resolv := "127.0.0.1", ""
	if s := l[network.Annotation]; s != "" {
		a, err := network.Parse(s)
		if err != nil {
			return err
		}
		own = a.IP().String()
		resolv = fmt.Sprintf("nameserver %s\noptions ndots:0 timeout:1 attempts:2\n", a.Server())
	}
	if l[labelOut] != "" {
		resolv = fmt.Sprintf("nameserver %s\noptions ndots:0 timeout:5 attempts:2\n", internet.Server)
	}
	dir := c.etc(x.ID())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, text := range map[string]string{
		"hosts":       fmt.Sprintf("127.0.0.1 localhost\n::1 localhost\n%s %s\n", own, x.ID()),
		"resolv.conf": resolv,
	} {
		f := filepath.Join(dir, name)
		// The file is replaced as a whole. Its mode is set apart from the
		// umask, since the container's user has to read it.
		if err := os.WriteFile(f+".new", []byte(text), 0o644); err != nil {
			return err
		}
		if err := errors.Join(os.Chmod(f+".new", 0o644), os.Rename(f+".new", f)); err != nil {
			return err
		}
	}
	return nil
}

// publish makes a container known on its network and hands its open ports to
// the engine, both for as long as t runs.
func (c *Client) publish(ctx context.Context, x containerd.Container, t containerd.Task, ports []workload.Port, open []forward.Socket) error {
	l, err := x.Labels(ctx)
	if err != nil {
		return err
	}
	if l[network.Annotation] == "" {
		return nil
	}
	a, err := network.Parse(l[network.Annotation])
	if err != nil {
		return err
	}
	to := make([]uint16, len(ports))
	for i, p := range ports {
		to[i] = p.Container
	}
	return forward.Publish(ctx, c.host.Ports, x.ID(), int(t.Pid()), a, open, to)
}
