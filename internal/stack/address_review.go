package stack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type localIPv4Observation struct {
	namespace string
	prefixes  []netip.Prefix
}

// ReviewLocalAddresses checks a proposed address plan against the exact
// active receipt and the caller's current local IPv4 interfaces and main
// route table. It does not reserve addresses or configure networking.
func ReviewLocalAddresses(ctx context.Context, s Spec, policy, policyPin, networkPin, discoveryPin, cidr, addressPin, dir, receipt, binary string) (LocalSessionReport, error) {
	r := LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}
	a, _, e := compileDNSAddressPlan(s, policy, policyPin, networkPin, discoveryPin, cidr)
	if e != nil {
		return r, e
	}
	if !imagePattern.MatchString(addressPin) || a.AddressPlanSHA256 != addressPin {
		return r, errors.New("independent address plan pin mismatch")
	}
	p, e := CompileNetworkPlan(s, policy, policyPin)
	if e != nil || p.NetworkPlanSHA256 != networkPin {
		return r, errors.New("network plan changed")
	}
	p.addressReview = &a
	return manageLocalWithPolicy(ctx, dir, receipt, binary, localAddressReview, &p, nil, nil, nil)
}

func parseMainIPv4Routes(raw string) ([]netip.Prefix, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 1 || len(lines) > 2049 || strings.Join(strings.Fields(lines[0]), " ") != "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT" {
		return nil, errors.New("invalid bounded IPv4 route observation")
	}
	var out []netip.Prefix
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 11 || len(f[0]) < 1 || len(f[0]) > 15 || len(f[1]) != 8 || len(f[2]) != 8 || len(f[7]) != 8 {
			return nil, errors.New("invalid IPv4 route row")
		}
		parse := func(s string) ([4]byte, error) {
			var b [4]byte
			n, e := strconv.ParseUint(s, 16, 32)
			if e != nil {
				return b, e
			}
			binary.LittleEndian.PutUint32(b[:], uint32(n))
			return b, nil
		}
		dst, e := parse(f[1])
		if e != nil {
			return nil, e
		}
		if _, e = parse(f[2]); e != nil {
			return nil, e
		}
		mask, e := parse(f[7])
		if e != nil {
			return nil, e
		}
		ones, bits := net.IPMask(mask[:]).Size()
		if bits != 32 {
			return nil, errors.New("noncontiguous route mask")
		}
		for _, i := range []int{3, 4, 5, 6, 8, 9, 10} {
			radix := 10
			if i == 3 {
				radix = 16
			}
			if _, e = strconv.ParseUint(f[i], radix, 64); e != nil {
				return nil, errors.New("invalid route field")
			}
		}
		p := netip.PrefixFrom(netip.AddrFrom4(dst), ones)
		if p.Masked() != p {
			return nil, errors.New("noncanonical route destination")
		}
		if ones != 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

func observeLocalIPv4(ctx context.Context) (localIPv4Observation, error) {
	var empty localIPv4Observation
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	ns, e := os.Readlink("/proc/self/ns/net")
	if e != nil || !strings.HasPrefix(ns, "net:[") || !strings.HasSuffix(ns, "]") {
		return empty, errors.New("local network namespace unavailable")
	}
	ifs, e := net.Interfaces()
	if e != nil || len(ifs) == 0 || len(ifs) > 256 {
		return empty, errors.New("bounded local interface observation unavailable")
	}
	var prefixes []netip.Prefix
	count := 0
	for _, iface := range ifs {
		if e = ctx.Err(); e != nil {
			return empty, e
		}
		addrs, e := iface.Addrs()
		if e != nil {
			return empty, errors.New("local interface address observation unavailable")
		}
		for _, a := range addrs {
			count++
			if count > 1024 {
				return empty, errors.New("local address observation bound exceeded")
			}
			n, ok := a.(*net.IPNet)
			if !ok {
				return empty, errors.New("unknown interface address format")
			}
			if n.IP.To4() == nil {
				continue
			}
			ones, bits := n.Mask.Size()
			ip, ok := netip.AddrFromSlice(n.IP.To4())
			if !ok || bits != 32 || ones < 1 {
				return empty, errors.New("invalid local IPv4 interface prefix")
			}
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones).Masked())
		}
	}
	f, e := os.Open("/proc/net/route")
	if e != nil {
		return empty, errors.New("local main route table unavailable")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	closeErr := f.Close()
	if e != nil || closeErr != nil || len(raw) > 128<<10 {
		return empty, errors.New("bounded main route observation unavailable")
	}
	routes, e := parseMainIPv4Routes(string(raw))
	if e != nil {
		return empty, e
	}
	prefixes = append(prefixes, routes...)
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	after, e := os.Readlink("/proc/self/ns/net")
	if e != nil || after != ns {
		return empty, errors.New("local network namespace changed")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	return localIPv4Observation{ns, prefixes}, nil
}

func checkLocalAddressOverlap(ctx context.Context, prefix netip.Prefix, observe func(context.Context) (localIPv4Observation, error)) (bool, error) {
	if ctx == nil || observe == nil || !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Masked() != prefix || !prefix.Addr().IsPrivate() || prefix.Bits() < 24 || prefix.Bits() > 28 {
		return false, errors.New("private canonical address proposal required")
	}
	first, e := observe(ctx)
	if e != nil {
		return false, e
	}
	second, e := observe(ctx)
	if e != nil || first.namespace == "" || !reflect.DeepEqual(first, second) {
		return false, errors.New("local IPv4 observations changed or unavailable")
	}
	if e = ctx.Err(); e != nil {
		return false, e
	}
	for _, p := range first.prefixes {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Masked() != p {
			return false, errors.New("invalid observed IPv4 prefix")
		}
		if p.Overlaps(prefix) {
			return true, nil
		}
	}
	return false, nil
}
