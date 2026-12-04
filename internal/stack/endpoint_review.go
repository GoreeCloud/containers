package stack

import (
	"context"
	"errors"
	"sort"
)

// ReviewLocalEndpoints matches the independently pinned network plan to
// a live receipt under the existing leases. It only observes private
// loopback listeners, never connects or configures a network.
func ReviewLocalEndpoints(ctx context.Context, s Spec, policy, policyPin, networkPin, dir, pin, binary string) (LocalSessionReport, error) {
	r := LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}
	p, e := CompileNetworkPlan(s, policy, policyPin)
	if e != nil {
		return r, e
	}
	if !imagePattern.MatchString(networkPin) || p.NetworkPlanSHA256 != networkPin {
		return r, errors.New("independent network plan pin mismatch")
	}
	return manageLocalWithPolicy(ctx, dir, pin, binary, localEndpointReview, &p, nil, nil, nil)
}

type endpointKey struct {
	id   string
	port int
}

func reviewPolicyEndpoints(ctx context.Context, p InstanceNetworkPlan, observe func(context.Context, string, int) (bool, error)) (int, int, error) {
	if ctx == nil || observe == nil {
		return 0, 0, errors.New("endpoint observation required")
	}
	known := map[string]bool{}
	for _, id := range p.Instances {
		if known[id] || id == "" {
			return 0, 0, errors.New("invalid instance set")
		}
		known[id] = true
	}
	seen := map[endpointKey]bool{}
	for _, c := range p.Connections {
		if !known[c.FromInstance] || !known[c.ToInstance] || c.FromInstance == c.ToInstance || c.Protocol != "tcp" || c.Port < 1024 || c.Port > 65535 {
			return 0, 0, errors.New("invalid endpoint connection")
		}
		seen[endpointKey{c.ToInstance, c.Port}] = true
		if len(seen) > 16 {
			return 0, 0, errors.New("endpoint observation bound exceeded")
		}
	}
	if len(seen) == 0 {
		return 0, 0, errors.New("nonempty explicit endpoint plan required")
	}
	keys := make([]endpointKey, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].id != keys[j].id {
			return keys[i].id < keys[j].id
		}
		return keys[i].port < keys[j].port
	})
	first := make([]bool, len(keys))
	ready := 0
	for pass := 0; pass < 2; pass++ {
		for i, k := range keys {
			if e := ctx.Err(); e != nil {
				return 0, 0, e
			}
			v, e := observe(ctx, k.id, k.port)
			if e != nil {
				return 0, 0, e
			}
			if pass == 0 {
				first[i] = v
				if v {
					ready++
				}
			} else if v != first[i] {
				return 0, 0, errors.New("endpoint observation changed")
			}
		}
	}
	if e := ctx.Err(); e != nil {
		return 0, 0, e
	}
	return len(keys), ready, nil
}
