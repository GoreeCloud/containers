// Package network joins containers to private networks.
//
// A network is a Linux bridge inside the private engine. It exists while a
// container uses it, and it leads nowhere: containers on it reach each other,
// but not the computer, other networks or the internet.
package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Annotation tells the attaching step which address a container was given.
const Annotation = "goreecloud.containers/address"

// Every network gets one block of 254 addresses out of this range. The range
// is only seen inside the engine, so it cannot clash with the person's own.
const (
	first, second = 10, 88
	maxNetworks   = 256
	firstHost     = 2 // 1 is the engine's own end
	lastHost      = 254
)

// Address is a container's place on its network.
type Address struct{ prefix netip.Prefix }

func make4(network, host int) Address {
	return Address{netip.PrefixFrom(netip.AddrFrom4([4]byte{first, second, byte(network), byte(host)}), 24)}
}

// Parse accepts only what Allocate gives out.
func Parse(s string) (Address, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p.Bits() != 24 || p.String() != s {
		return Address{}, fmt.Errorf("%q is not an address of a private network", s)
	}
	b := p.Addr().As4()
	if b[0] != first || b[1] != second || b[3] < firstHost || b[3] > lastHost {
		return Address{}, fmt.Errorf("%q is not an address of a private network", s)
	}
	return Address{p}, nil
}

func (a Address) String() string { return a.prefix.String() }
func (a Address) IP() netip.Addr { return a.prefix.Addr() }

// Server is where containers on this network ask for names.
func (a Address) Server() netip.Addr {
	b := a.prefix.Addr().As4()
	b[3] = 1
	return netip.AddrFrom4(b)
}

func (a Address) network() int      { return int(a.prefix.Addr().As4()[2]) }
func (a Address) host() int         { return int(a.prefix.Addr().As4()[3]) }
func (a Address) engineEnd() string { return a.Server().String() + "/24" }
func (a Address) bridge() string    { return fmt.Sprintf("gc%d", a.network()) }
func (a Address) link() string      { return fmt.Sprintf("gc%d-%d", a.network(), a.host()) }

// hardware is a fixed hardware address for one host on this network. Linux
// would pick a new one at every start, while neighbours still remember the old
// one and send into the void until they notice.
func (a Address) hardware(host int) net.HardwareAddr {
	return net.HardwareAddr{0x02, 0x67, 0x63, second, byte(a.network()), byte(host)} // 02: assigned locally
}

// Member is a container that already has an address.
type Member struct {
	Network string
	Address Address
}

// Allocate gives a new container the lowest free address on its network.
func Allocate(name string, members []Member) (Address, error) {
	block := -1
	blocks := map[int]bool{}
	hosts := map[int]bool{}
	for _, m := range members {
		blocks[m.Address.network()] = true
		if m.Network != name {
			continue
		}
		if block >= 0 && block != m.Address.network() {
			return Address{}, fmt.Errorf("network %s has two address blocks", name)
		}
		block = m.Address.network()
		hosts[m.Address.host()] = true
	}
	for i := 0; block < 0; i++ {
		if i == maxNetworks {
			return Address{}, errors.New("all private networks are in use")
		}
		if !blocks[i] {
			block = i
		}
	}
	for h := firstHost; h <= lastHost; h++ {
		if !hosts[h] {
			return make4(block, h), nil
		}
	}
	return Address{}, fmt.Errorf("network %s is full", name)
}
