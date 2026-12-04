package engine

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Only aggregate interface information is serialized. Namespace identity
// is boot-local evidence; no traffic policy enforcement follows.
type BoundNetworkObservation struct {
	interfaceSet   string
	Namespace      NamespaceIdentity `json:"-"`
	InterfaceCount int               `json:"interfaceCount"`
	LoopbackOnly   bool              `json:"loopbackOnly"`
}

func parseNetDevices(raw string) (BoundNetworkObservation, error) {
	var empty BoundNetworkObservation
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 3 || len(lines) > 258 || !strings.Contains(lines[0], "Receive") || !strings.Contains(lines[0], "Transmit") || !strings.Contains(lines[1], "face") {
		return empty, errors.New("invalid bounded device observation")
	}
	seen := map[string]bool{}
	for _, line := range lines[2:] {
		name, fields, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || len(name) == 0 || len(name) > 15 || strings.ContainsAny(name, " \t\r\n/") || seen[name] {
			return empty, errors.New("invalid interface observation")
		}
		values := strings.Fields(fields)
		if len(values) != 16 {
			return empty, errors.New("invalid interface counters")
		}
		for _, v := range values {
			if _, e := strconv.ParseUint(v, 10, 64); e != nil {
				return empty, errors.New("invalid interface counters")
			}
		}
		seen[name] = true
	}
	if !seen["lo"] {
		return empty, errors.New("loopback interface not observed")
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return BoundNetworkObservation{InterfaceCount: len(seen), LoopbackOnly: len(seen) == 1, interfaceSet: strings.Join(names, "\x00")}, nil
}

// ObserveBoundNetwork holds the per-ID lock and checks receipt generation
// before and after both observations. No PID, interface name, counters,
// routes, address or namespace handle is exposed or modified.
func (e *Engine) ObserveBoundNetwork(ctx context.Context, want InstanceBinding) (BoundNetworkObservation, error) {
	var result BoundNetworkObservation
	err := e.mutate(ctx, want.ID, func() error {
		state, b, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || state.Status != "running" || !sameBinding(want, b, "running") {
			return errors.New("live reviewed binding required")
		}
		proc, err := os.OpenRoot("/proc/" + strconv.FormatInt(state.PID, 10))
		if err != nil {
			return errors.New("bound process observation unavailable")
		}
		defer proc.Close()
		host, err := observedNetNamespace("/proc/self/ns/net")
		if err != nil {
			return err
		}
		guestPath := "/proc/" + strconv.FormatInt(state.PID, 10) + "/ns/net"
		read := func() (BoundNetworkObservation, error) {
			before, err := observedNetNamespace(guestPath)
			if err != nil || before == host {
				return BoundNetworkObservation{}, errors.New("distinct private network namespace required")
			}
			raw, e := boundedKernelRead(proc, "net/dev")
			if e != nil {
				return BoundNetworkObservation{}, errors.New("bound interface observation unavailable")
			}
			obs, err := parseNetDevices(raw)
			if err != nil {
				return BoundNetworkObservation{}, err
			}
			after, err := observedNetNamespace(guestPath)
			if err != nil || after != before {
				return BoundNetworkObservation{}, errors.New("network namespace changed")
			}
			obs.Namespace = before
			return obs, nil
		}
		first, err := read()
		if err != nil {
			return err
		}
		second, err := read()
		if err != nil || first != second {
			return errors.New("bound interface observation changed")
		}
		after, confirmed, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || after.Status != "running" || !sameBinding(want, confirmed, "running") {
			return errors.New("runtime binding changed during network observation")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		hostAfter, err := observedNetNamespace("/proc/self/ns/net")
		if err != nil || hostAfter != host {
			return errors.New("caller namespace changed")
		}
		result = first
		return nil
	})
	if err != nil {
		return BoundNetworkObservation{}, err
	}
	return result, nil
}
