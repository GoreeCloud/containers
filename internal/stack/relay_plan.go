package stack

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
)

// RelayPlan is the proposed per-guest loopback address/port contract.
// Loopback aliases are deliberately NOT the RFC1918 addresses used by the
// separate routed-network proposal. Only a live namespace-bound relay may
// make these aliases reachable.
type RelayRoute struct {
	ClientInstance string `json:"clientInstance"`
	TargetInstance string `json:"targetInstance"`
	Service        string `json:"service"`
	Alias          string `json:"alias"`
	Port           int    `json:"port"`
}
type RelayPlan struct {
	ReadOnly             bool         `json:"readOnly"`
	NetworkPlanSHA256    string       `json:"networkPlanSHA256"`
	DiscoverySHA256      string       `json:"discoverySHA256"`
	RelayPlanSHA256      string       `json:"relayPlanSHA256"`
	Routes               []RelayRoute `json:"routes"`
	TransportConfigured  bool         `json:"transportConfigured"`
	DNSConfigured        bool         `json:"dnsConfigured"`
	CallerAuthenticated  bool         `json:"callerAuthenticated"`
	DeploymentAuthorized bool         `json:"deploymentAuthorized"`
}

func compileRelayPlan(s Spec, policy, policyPin, networkPin, discoveryPin string) (RelayPlan, DNSAddressPlan, ServiceDiscoveryPlan, error) {
	var p RelayPlan
	var a DNSAddressPlan
	n, e := CompileNetworkPlan(s, policy, policyPin)
	if e != nil {
		return p, a, ServiceDiscoveryPlan{}, e
	}
	if !imagePattern.MatchString(networkPin) || n.NetworkPlanSHA256 != networkPin {
		return p, a, ServiceDiscoveryPlan{}, errors.New("independent network pin required")
	}
	d, e := CompileServiceDiscovery(s, policy, policyPin, networkPin)
	if e != nil {
		return p, a, d, e
	}
	if !imagePattern.MatchString(discoveryPin) || d.DiscoverySHA256 != discoveryPin {
		return p, a, d, errors.New("independent discovery pin required")
	}
	if len(n.Instances) < 1 || len(n.Instances) > 32 || len(n.Connections) > 64 {
		return p, a, d, errors.New("relay fixture capacity exceeded")
	}
	a = DNSAddressPlan{ReadOnly: true, NetworkPlanSHA256: networkPin, DiscoverySHA256: discoveryPin, Addresses: []DNSAddress{}}
	alias := map[string]string{}
	for i, id := range n.Instances {
		ip := fmt.Sprintf("127.77.0.%d", i+1)
		alias[id] = ip
		a.Addresses = append(a.Addresses, DNSAddress{Instance: id, IPv4: ip})
	}
	p = RelayPlan{ReadOnly: true, NetworkPlanSHA256: networkPin, DiscoverySHA256: discoveryPin, Routes: []RelayRoute{}}
	seen := map[InstanceConnection]bool{}
	for _, entry := range d.Entries {
		for _, id := range entry.TargetInstances {
			k := InstanceConnection{entry.ClientInstance, id, "tcp", entry.Port}
			if seen[k] || alias[k.FromInstance] == "" || alias[id] == "" || k.FromInstance == id {
				return RelayPlan{}, DNSAddressPlan{}, d, errors.New("invalid relay route")
			}
			seen[k] = true
			p.Routes = append(p.Routes, RelayRoute{k.FromInstance, id, entry.Service, alias[id], k.Port})
		}
	}
	if len(seen) != len(n.Connections) {
		return RelayPlan{}, DNSAddressPlan{}, d, errors.New("incomplete relay route set")
	}
	for _, k := range n.Connections {
		if !seen[k] {
			return RelayPlan{}, DNSAddressPlan{}, d, errors.New("relay policy mismatch")
		}
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return RelayPlan{}, DNSAddressPlan{}, d, e
	}
	p.RelayPlanSHA256 = digestBytes(raw)
	a.AddressPlanSHA256 = p.RelayPlanSHA256
	return p, a, d, nil
}
func CompileRelayPlan(s Spec, policy, policyPin, networkPin, discoveryPin string) (RelayPlan, error) {
	p, _, _, e := compileRelayPlan(s, policy, policyPin, networkPin, discoveryPin)
	return p, e
}
func SelectRelayRoute(s Spec, policy, policyPin, networkPin, discoveryPin, relayPin, caller, target string, port int) (RelayRoute, error) {
	p, e := CompileRelayPlan(s, policy, policyPin, networkPin, discoveryPin)
	if e != nil {
		return RelayRoute{}, e
	}
	if !imagePattern.MatchString(relayPin) || p.RelayPlanSHA256 != relayPin {
		return RelayRoute{}, errors.New("independent relay pin required")
	}
	for _, r := range p.Routes {
		if r.ClientInstance == caller && r.TargetInstance == target && r.Port == port {
			return r, nil
		}
	}
	return RelayRoute{}, errors.New("default deny: exact directed relay route missing")
}

// ResolveRelayDNSPreview returns only aliases of the proposed relay routes.
// It never claims that aliases are listening or that caller identity is live.
func ResolveRelayDNSPreview(s Spec, policy, policyPin, networkPin, discoveryPin, relayPin, caller, queryHex string) (DNSPreview, error) {
	p, a, d, e := compileRelayPlan(s, policy, policyPin, networkPin, discoveryPin)
	if e != nil {
		return DNSPreview{}, e
	}
	if !imagePattern.MatchString(relayPin) || p.RelayPlanSHA256 != relayPin {
		return DNSPreview{}, errors.New("independent relay pin required")
	}
	if len(queryHex) < 24 || len(queryHex) > 1024 {
		return DNSPreview{}, errors.New("bounded DNS question required")
	}
	q, e := hex.DecodeString(queryHex)
	if e != nil {
		return DNSPreview{}, e
	}
	for _, v := range a.Addresses {
		ip, e := netip.ParseAddr(v.IPv4)
		if e != nil || !ip.Is4() || !ip.IsLoopback() {
			return DNSPreview{}, errors.New("invalid relay alias")
		}
	}
	return resolveDNSQuery(a, d, caller, q)
}
