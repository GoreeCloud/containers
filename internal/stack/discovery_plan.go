package stack

import (
	"encoding/json"
	"errors"
	"sort"
)

type ServiceDiscoveryEntry struct {
	ClientInstance  string   `json:"clientInstance"`
	Service         string   `json:"service"`
	Port            int      `json:"port"`
	TargetInstances []string `json:"targetInstances"`
}
type ServiceDiscoveryPlan struct {
	ReadOnly             bool                    `json:"readOnly"`
	NetworkPlanSHA256    string                  `json:"networkPlanSHA256"`
	DiscoverySHA256      string                  `json:"discoverySHA256"`
	Entries              []ServiceDiscoveryEntry `json:"entries"`
	DNSConfigured        bool                    `json:"dnsConfigured"`
	NetworkEnforced      bool                    `json:"networkEnforced"`
	DeploymentAuthorized bool                    `json:"deploymentAuthorized"`
}

func CompileServiceDiscovery(s Spec, policy, pin, networkPin string) (ServiceDiscoveryPlan, error) {
	n, e := CompileNetworkPlan(s, policy, pin)
	if e != nil {
		return ServiceDiscoveryPlan{}, e
	}
	if n.NetworkPlanSHA256 != networkPin {
		return ServiceDiscoveryPlan{}, errors.New("independent network plan pin mismatch")
	}
	p, e := PlanInstances(s)
	if e != nil {
		return ServiceDiscoveryPlan{}, e
	}
	services := map[string]string{}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			services[i.ID] = i.Service
		}
	}
	type key struct {
		from, svc string
		port      int
	}
	grouped := map[key][]string{}
	for _, c := range n.Connections {
		k := key{c.FromInstance, services[c.ToInstance], c.Port}
		if k.svc == "" {
			return ServiceDiscoveryPlan{}, errors.New("unmatched discovery target")
		}
		grouped[k] = append(grouped[k], c.ToInstance)
	}
	out := ServiceDiscoveryPlan{ReadOnly: true, NetworkPlanSHA256: networkPin, Entries: []ServiceDiscoveryEntry{}}
	for k, ids := range grouped {
		sort.Strings(ids)
		out.Entries = append(out.Entries, ServiceDiscoveryEntry{k.from, k.svc, k.port, ids})
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.ClientInstance != b.ClientInstance {
			return a.ClientInstance < b.ClientInstance
		}
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		return a.Port < b.Port
	})
	raw, e := json.Marshal(out)
	if e != nil {
		return ServiceDiscoveryPlan{}, e
	}
	out.DiscoverySHA256 = digestBytes(raw)
	return out, nil
}
