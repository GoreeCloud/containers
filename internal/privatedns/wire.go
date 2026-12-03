// Package privatedns implements a bounded nonrecursive IPv4-only DNS view.
package privatedns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var serviceName = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")

// Resolve answers only explicit names in a caller-specific view. No socket,
// caller identity assertion, recursion or host resolver access.
func Resolve(view map[string][]netip.Addr, q []byte) ([]byte, int, int, error) {
	if len(q) < 17 || len(q) > 512 {
		return nil, 0, 0, errors.New("invalid DNS question size")
	}
	flags := binary.BigEndian.Uint16(q[2:4])
	if flags & ^uint16(0x0100) != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 || binary.BigEndian.Uint16(q[6:8]) != 0 || binary.BigEndian.Uint16(q[8:10]) != 0 || binary.BigEndian.Uint16(q[10:12]) != 0 {
		return nil, 0, 0, errors.New("unsupported DNS query header")
	}
	off := 12
	var labels []string
	for {
		if off >= len(q) || off >= 267 {
			return nil, 0, 0, errors.New("truncated DNS question")
		}
		n := int(q[off])
		off++
		if n == 0 {
			break
		}
		if n > 63 || off+n > len(q) || off+n > 267 {
			return nil, 0, 0, errors.New("invalid or compressed DNS name")
		}
		label := string(q[off : off+n])
		off += n
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return nil, 0, 0, errors.New("invalid DNS label")
			}
		}
		labels = append(labels, strings.ToLower(label))
	}
	if len(q) != off+4 {
		return nil, 0, 0, errors.New("unexpected DNS trailing content")
	}
	typ, class := binary.BigEndian.Uint16(q[off:off+2]), binary.BigEndian.Uint16(q[off+2:])
	if class != 1 || typ != 1 && typ != 28 {
		return nil, 0, 0, errors.New("only IN A/AAAA preview supported")
	}

	code := 5
	ips := map[netip.Addr]bool{}
	if len(labels) == 3 && labels[1] == "gc" && labels[2] == "internal" && serviceName.MatchString(labels[0]) {
		code = 3
		if entries, ok := view[labels[0]]; ok {
			code = 0
			for _, addr := range entries {
				if !addr.Is4() {
					return nil, 0, 0, errors.New("invalid IPv4 view")
				}
				if typ == 1 {
					ips[addr] = true
				}
			}
		}
	}
	answers := make([]netip.Addr, 0, len(ips))
	for a := range ips {
		answers = append(answers, a)
	}
	sort.Slice(answers, func(i, j int) bool { return answers[i].Less(answers[j]) })
	out := append([]byte{}, q...)
	// QR and AA only for internal authorized/NXDOMAIN responses. Never RA.
	responseFlags := uint16(0x8000) | flags | uint16(code)
	if code != 5 {
		responseFlags |= 0x0400
	}
	binary.BigEndian.PutUint16(out[2:4], responseFlags)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	for _, a := range answers {
		// owner-name compression to the already validated question at offset 12;
		// A, IN, TTL zero, RDLENGTH 4.
		out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		addr := a.As4()
		out = append(out, addr[:]...)
	}
	if len(out) > 512 {
		return nil, 0, 0, errors.New("DNS response exceeds preview bound")
	}
	return out, code, len(answers), nil
}
