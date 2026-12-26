// Package internet lets one container reach the internet, and nothing else.
//
// The container gets a network device whose packets end up in a small program
// of its own, outside the engine. That program speaks TCP and UDP with the
// container and opens an ordinary connection for each one, so it can decide
// about every single connection. Only public addresses that do not belong to
// this computer are allowed. It never sees another container's traffic, and a
// fault in it harms only the container that caused it.
package internet

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/containerd/callscreen"
)

// The container's end and ours. They only exist inside one container.
var (
	Inside = netip.MustParsePrefix("10.87.0.2/24")
	Server = netip.MustParseAddr("10.87.0.1") // answers names
)

const (
	// Device is what the container calls its connection.
	Device = "internet0"
	// MTU is large because packets only travel inside this computer.
	MTU = 65520
	// Annotation tells the attaching step that a container may go out.
	Annotation = "goreecloud.containers/internet"
)

// rules decides where a container may connect to.
type rules struct {
	mu   sync.Mutex
	own  map[netip.Addr]bool
	read time.Time

	addresses func() ([]net.Addr, error)
}

// allow also looks at this computer's own addresses. A service here may be
// kept from the outside by a firewall that does not see what comes from within.
func (r *rules) allow(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() || callscreen.Classify(a) != callscreen.ClassPublic {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.own == nil || time.Since(r.read) > time.Second {
		list, err := r.addresses()
		if err != nil {
			r.own = nil
			return false
		}
		r.own, r.read = map[netip.Addr]bool{}, time.Now()
		for _, x := range list {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					r.own[ip.Unmap()] = true
				}
			}
		}
	}
	return !r.own[a]
}
