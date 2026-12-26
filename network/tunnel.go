package network

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Tunnel makes a network device in the container whose first process is pid,
// and sends everything there that is not for its private network. Packets come
// out of the returned file. The container itself cannot change any of this.
func Tunnel(pid int, name string, inside netip.Prefix, gateway netip.Addr, mtu int) (*os.File, error) {
	var device *os.File
	err := within(pid, func() error {
		// A device belongs to the network space that it is opened in.
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("this computer offers no network tunnels: %w", err)
		}
		device = os.NewFile(uintptr(fd), "/dev/net/tun")
		req, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
			return fmt.Errorf("make the connection: %w", err)
		}
		// There is no IPv6, and trying it would only cost time.
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", []byte("1"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		addr, err := netlink.ParseAddr(inside.String())
		if err != nil {
			return err
		}
		return errors.Join(
			netlink.LinkSetMTU(l, mtu),
			netlink.AddrAdd(l, addr),
			netlink.LinkSetUp(l),
			netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: gateway.AsSlice()}),
		)
	})
	if err != nil {
		if device != nil {
			device.Close()
		}
		return nil, fmt.Errorf("connect the container to the internet: %w", err)
	}
	return device, nil
}

// Seal keeps a container from passing packets on between the networks it is
// on. Linux copies that setting from the computer, where Docker turns it on.
func Seal(pid int) error {
	return within(pid, func() error {
		for _, f := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
			if err := os.WriteFile(f, []byte("0"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("keep networks apart: %w", err)
			}
		}
		return nil
	})
}

// within runs do inside a container's network space.
func within(pid int, do func() error) error {
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return fmt.Errorf("find the container's network space: %w", err)
	}
	defer ns.Close()
	out := make(chan error)
	go func() {
		// Never unlocked: the thread ends here, so that nothing else can run
		// in the wrong place.
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			out <- fmt.Errorf("enter the container's network space: %w", err)
			return
		}
		out <- do()
	}()
	return <-out
}
