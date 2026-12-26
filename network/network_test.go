package network

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

func TestAllocate(t *testing.T) {
	var members []Member
	add := func(name, want string) {
		t.Helper()
		a, err := Allocate(name, members)
		if err != nil || a.String() != want {
			t.Fatalf("%s: got %v %v, want %s", name, a, err, want)
		}
		if again, err := Parse(a.String()); err != nil || again != a {
			t.Fatalf("%v does not read back: %v", a, err)
		}
		members = append(members, Member{name, a})
	}
	add("web", "10.88.0.2/24")
	add("web", "10.88.0.3/24")
	add("db", "10.88.1.2/24")
	add("web", "10.88.0.4/24")
	members = append(members[:1], members[2:]...) // a removed container frees its address
	add("web", "10.88.0.3/24")
	members = members[1:2] // only db is left, so web's block is free again
	add("other", "10.88.0.2/24")
}

func TestFullNetworksAreRefused(t *testing.T) {
	var members []Member
	for range lastHost - firstHost + 1 {
		a, err := Allocate("web", members)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, Member{"web", a})
	}
	if a, err := Allocate("web", members); err == nil {
		t.Fatalf("gave out %v on a full network", a)
	}
	for i := range maxNetworks - 1 {
		members = append(members, Member{fmt.Sprint("n", i), make4(i+1, 2)})
	}
	if a, err := Allocate("one-more", members); err == nil {
		t.Fatalf("gave out %v with every network in use", a)
	}
}

func TestOnlyOurAddressesAreAccepted(t *testing.T) {
	for _, s := range []string{"", "10.88.0.2", "10.88.0.1/24", "10.88.0.0/24", "10.88.0.255/24", "10.88.0.2/16", "10.89.0.2/24",
		"192.168.1.5/24", "10.88.0.2/24 ", "010.88.0.2/24", "::1/128", "10.88.0.2/24;x"} {
		if a, err := Parse(s); err == nil {
			t.Errorf("accepted %q as %v", s, a)
		}
	}
}

// TestAttach works on real links, in a network space of its own. It needs
// rights that an ordinary test run does not have.
func TestAttach(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root in a network space of its own; the live test covers this for ordinary users")
	}
	runtime.LockOSThread() // a network space belongs to a thread
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	lab, err := netns.New()
	if err != nil {
		t.Skip(err)
	}
	defer netns.Set(home)
	defer lab.Close()

	start := func() int {
		c := exec.Command("sleep", "60")
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		return c.Process.Pid
	}
	pid := start()
	a := make4(3, 7)
	for i := range 2 { // the second time takes the place of the first
		if i == 1 {
			pid = start()
		}
		if err := Attach(pid, a); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	eth, err := h.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := h.AddrList(eth, netlink.FAMILY_V4)
	routes, _ := h.RouteList(nil, netlink.FAMILY_V4)
	if len(addrs) != 1 || addrs[0].IPNet.String() != "10.88.3.7/24" || len(routes) != 1 || routes[0].Dst.String() != "10.88.3.0/24" {
		t.Fatalf("addresses %v, routes %v: a container must only know its own network", addrs, routes)
	}
	// Both ends keep their hardware address whoever comes and goes.
	bridge, err := netlink.LinkByName("gc3")
	if err != nil || bridge.Attrs().HardwareAddr.String() != "02:67:63:58:03:01" || eth.Attrs().HardwareAddr.String() != "02:67:63:58:03:07" {
		t.Fatalf("hardware addresses %v and %v, %v", bridge.Attrs().HardwareAddr, eth.Attrs().HardwareAddr, err)
	}
	links, _ := netlink.LinkList()
	var names []string
	for _, l := range links {
		names = append(names, l.Attrs().Name)
	}
	if got := strings.Join(names, " "); !strings.Contains(got, "gc3 ") || !strings.Contains(got, "gc3-7") {
		t.Fatalf("links: %s", got)
	}
}
