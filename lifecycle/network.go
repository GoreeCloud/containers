package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"

	"github.com/GoreeCloud/containers/forward"
	"github.com/GoreeCloud/containers/network"
	"github.com/GoreeCloud/containers/workload"
)

// planPorts tries every port and lets go again, so that a plan can say which
// ones are taken. A container that already runs holds its own.
func planPorts(p Plan, bad func(string, string)) {
	if !p.Runnable() || p.Action == "nothing; it is already running" {
		return
	}
	var open []*net.TCPListener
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

func listenOne(p workload.Port) (*net.TCPListener, error) {
	a, err := netip.ParseAddr(p.Address)
	if err != nil {
		return nil, err
	}
	return forward.Listen(netip.AddrPortFrom(a, p.Host))
}

func listen(ports []workload.Port) ([]*net.TCPListener, error) {
	var open []*net.TCPListener
	for _, p := range ports {
		l, err := listenOne(p)
		if err != nil {
			return open, err
		}
		open = append(open, l)
	}
	return open, nil
}

func closeAll(open []*net.TCPListener) {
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

// publish hands the open ports to the engine for as long as t runs.
func (c *Client) publish(ctx context.Context, x containerd.Container, t containerd.Task, ports []workload.Port, open []*net.TCPListener) error {
	if len(ports) == 0 {
		return nil
	}
	l, err := x.Labels(ctx)
	if err != nil {
		return err
	}
	a, err := network.Parse(l[network.Annotation])
	if err != nil {
		return err
	}
	to := make([]uint16, len(ports))
	for i, p := range ports {
		to[i] = p.Container
	}
	return forward.Publish(ctx, c.host.Ports, x.ID(), int(t.Pid()), a.IP(), open, to)
}
