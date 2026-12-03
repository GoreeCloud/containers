package stack

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/privatedns"
	"net/netip"
	"sort"
)

// DNSAddressPlan is an inert proposal. It neither reserves addresses nor
// verifies host overlap. DNS responses are scoped to a logical caller
// supplied by the offline reviewer, not an authenticated network peer.
type DNSAddress struct {
	Instance string `json:"instance"`
	IPv4     string `json:"ipv4"`
}
type DNSAddressPlan struct {
	ReadOnly             bool         `json:"readOnly"`
	NetworkPlanSHA256    string       `json:"networkPlanSHA256"`
	DiscoverySHA256      string       `json:"discoverySHA256"`
	AddressPlanSHA256    string       `json:"addressPlanSHA256"`
	CIDR                 string       `json:"cidr"`
	Addresses            []DNSAddress `json:"addresses"`
	HostOverlapVerified  bool         `json:"hostOverlapVerified"`
	DNSConfigured        bool         `json:"dnsConfigured"`
	NetworkEnforced      bool         `json:"networkEnforced"`
	DeploymentAuthorized bool         `json:"deploymentAuthorized"`
}
type DNSPreview struct {
	ReadOnly             bool   `json:"readOnly"`
	AddressPlanSHA256    string `json:"addressPlanSHA256"`
	ResponseHex          string `json:"responseHex"`
	RCode                int    `json:"rcode"`
	Answers              int    `json:"answers"`
	CallerAuthenticated  bool   `json:"callerAuthenticated"`
	DNSConfigured        bool   `json:"dnsConfigured"`
	NetworkEnforced      bool   `json:"networkEnforced"`
	DeploymentAuthorized bool   `json:"deploymentAuthorized"`
}

func compileDNSAddressPlan(s Spec, policy, policyPin, networkPin, discoveryPin, cidr string) (DNSAddressPlan, ServiceDiscoveryPlan, error) {
	var out DNSAddressPlan
	d, e := CompileServiceDiscovery(s, policy, policyPin, networkPin)
	if e != nil {
		return out, d, e
	}
	if !imagePattern.MatchString(discoveryPin) || d.DiscoverySHA256 != discoveryPin {
		return out, d, errors.New("independent discovery pin mismatch")
	}
	prefix, e := netip.ParsePrefix(cidr)
	if e != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix || prefix.String() != cidr || prefix.Bits() < 24 || prefix.Bits() > 28 || !prefix.Addr().IsPrivate() {
		return out, d, errors.New("canonical RFC1918 IPv4 /24–/28 required")
	}
	p, e := PlanInstances(s)
	if e != nil {
		return out, d, e
	}
	if p.InstanceCount < 1 || p.InstanceCount > 64 || p.InstanceCount > (1<<(32-prefix.Bits()))-2 {
		return out, d, errors.New("address plan capacity exceeded")
	}
	ids := []string{}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			ids = append(ids, i.ID)
		}
	}
	sort.Strings(ids)
	out = DNSAddressPlan{ReadOnly: true, NetworkPlanSHA256: networkPin, DiscoverySHA256: discoveryPin, CIDR: cidr, Addresses: []DNSAddress{}}
	a := prefix.Addr()
	for _, id := range ids {
		a = a.Next()
		out.Addresses = append(out.Addresses, DNSAddress{id, a.String()})
	}
	raw, e := json.Marshal(out)
	if e != nil {
		return DNSAddressPlan{}, d, e
	}
	out.AddressPlanSHA256 = digestBytes(raw)
	return out, d, nil
}
func CompileDNSAddressPlan(s Spec, policy, policyPin, networkPin, discoveryPin, cidr string) (DNSAddressPlan, error) {
	p, _, e := compileDNSAddressPlan(s, policy, policyPin, networkPin, discoveryPin, cidr)
	return p, e
}

// ResolveDNSPreview handles only one uncompressed standard IN question,
// no extensions, forwarding, recursion, socket, or arbitrary suffix.
// Names are SERVICE.gc.internal. A result discloses only addresses of
// targets in the explicit caller discovery view. Port policy remains a
// separate enforcement requirement; a DNS answer never permits traffic.
func ResolveDNSPreview(s Spec, policy, policyPin, networkPin, discoveryPin, cidr, addressPin, caller, queryHex string) (DNSPreview, error) {
	r := DNSPreview{ReadOnly: true}
	p, d, e := compileDNSAddressPlan(s, policy, policyPin, networkPin, discoveryPin, cidr)
	if e != nil {
		return r, e
	}
	if !imagePattern.MatchString(addressPin) || p.AddressPlanSHA256 != addressPin {
		return r, errors.New("independent address plan pin mismatch")
	}
	if len(queryHex) > 1024 || len(queryHex) < 24 {
		return r, errors.New("bounded DNS query required")
	}
	query, e := hex.DecodeString(queryHex)
	if e != nil {
		return r, errors.New("invalid DNS query encoding")
	}
	r, e = resolveDNSQuery(p, d, caller, query)
	return r, e
}
func resolveDNSQuery(p DNSAddressPlan, d ServiceDiscoveryPlan, caller string, q []byte) (DNSPreview, error) {
	empty := DNSPreview{ReadOnly: true}
	known := map[string]netip.Addr{}
	for _, a := range p.Addresses {
		ip, e := netip.ParseAddr(a.IPv4)
		if e != nil || !ip.Is4() {
			return empty, errors.New("invalid proposed address")
		}
		known[a.Instance] = ip
	}
	if _, ok := known[caller]; !ok {
		return empty, errors.New("unknown logical caller")
	}
	view := map[string][]netip.Addr{}
	for _, entry := range d.Entries {
		if entry.ClientInstance != caller {
			continue
		}
		for _, id := range entry.TargetInstances {
			addr, ok := known[id]
			if !ok {
				return empty, errors.New("unmatched proposed address")
			}
			view[entry.Service] = append(view[entry.Service], addr)
		}
	}
	raw, code, answers, e := privatedns.Resolve(view, q)
	if e != nil {
		return empty, e
	}
	return DNSPreview{ReadOnly: true, AddressPlanSHA256: p.AddressPlanSHA256, ResponseHex: hex.EncodeToString(raw), RCode: code, Answers: answers}, nil
}
