package network

import (
	"errors"
	"fmt"
	"os"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// Attach connects the container whose first process is pid. It runs inside
// the engine, after the container's own network space was made and before its
// program starts.
//
// The container gets no route beyond its own network.
func Attach(pid int, a Address) error {
	bridge, err := ensureBridge(a)
	if err != nil {
		return err
	}
	// One left by a container that ended a moment ago may still be going away.
	if old, err := netlink.LinkByName(a.link()); err == nil {
		if err := netlink.LinkDel(old); err != nil {
			return fmt.Errorf("remove the old connection: %w", err)
		}
	}
	mine := netlink.NewLinkAttrs()
	mine.Name = a.link()
	mine.MasterIndex = bridge.Attrs().Index
	pair := &netlink.Veth{LinkAttrs: mine, PeerName: "eth0", PeerNamespace: netlink.NsPid(pid), PeerHardwareAddr: a.hardware(a.host())}
	if err := netlink.LinkAdd(pair); err != nil {
		return fmt.Errorf("connect the container: %w", err)
	}
	if err := inContainer(pid, a); err != nil {
		return errors.Join(err, netlink.LinkDel(pair))
	}
	if err := netlink.LinkSetUp(pair); err != nil {
		return fmt.Errorf("connect the container: %w", err)
	}
	return nil
}

func ensureBridge(a Address) (netlink.Link, error) {
	l, err := netlink.LinkByName(a.bridge())
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = a.bridge()
		// Otherwise it takes on the address of a member, and changes with them.
		attrs.HardwareAddr = a.hardware(1)
		if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: attrs}); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("make the network: %w", err)
		}
		l, err = netlink.LinkByName(a.bridge())
	}
	if err != nil {
		return nil, fmt.Errorf("find the network: %w", err)
	}
	if l.Type() != "bridge" {
		return nil, fmt.Errorf("%s is not a network", a.bridge())
	}
	end, err := netlink.ParseAddr(a.engineEnd())
	if err != nil {
		return nil, err
	}
	if err := netlink.AddrReplace(l, end); err != nil {
		return nil, fmt.Errorf("give the network its address: %w", err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return nil, fmt.Errorf("start the network: %w", err)
	}
	return l, nil
}

func inContainer(pid int, a Address) error {
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return fmt.Errorf("find the container's network space: %w", err)
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return fmt.Errorf("enter the container's network space: %w", err)
	}
	defer h.Close()
	eth, err := h.LinkByName("eth0")
	if err != nil {
		return err
	}
	addr, err := netlink.ParseAddr(a.String())
	if err != nil {
		return err
	}
	if err := h.AddrAdd(eth, addr); err != nil {
		return fmt.Errorf("give the container its address: %w", err)
	}
	return h.LinkSetUp(eth)
}
