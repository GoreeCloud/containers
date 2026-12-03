package stack

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

type InstanceConnection struct {
	FromInstance string `json:"fromInstance"`
	ToInstance   string `json:"toInstance"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
}
type InstanceNetworkPlan struct {
	addressReview             *DNSAddressPlan
	ReadOnly                  bool                 `json:"readOnly"`
	StackSHA256               string               `json:"stackSHA256"`
	InstancePlanSHA256        string               `json:"instancePlanSHA256"`
	PolicySHA256              string               `json:"policySHA256"`
	NetworkPlanSHA256         string               `json:"networkPlanSHA256"`
	ProposedDefaultDeny       bool                 `json:"proposedDefaultDeny"`
	Instances                 []string             `json:"instances"`
	Connections               []InstanceConnection `json:"connections"`
	NetworkEnforced           bool                 `json:"networkEnforced"`
	RuntimeBindingsVerified   bool                 `json:"runtimeBindingsVerified"`
	MIPSAuthorizationVerified bool                 `json:"mipsAuthorizationVerified"`
	DeploymentAuthorized      bool                 `json:"deploymentAuthorized"`
}

// CompileNetworkPlan takes only a freshly loaded/pinned policy. It expands
// exact service rules into stable logical instance IDs, not runtime IDs, IP
// addresses or authenticated process generations.
func CompileNetworkPlan(s Spec, name, pin string) (InstanceNetworkPlan, error) {
	var empty InstanceNetworkPlan
	r, e := LoadNetworkReview(s, name, pin)
	if e != nil {
		return empty, e
	}
	p, e := PlanInstances(s)
	if e != nil {
		return empty, e
	}
	if p.SpecSHA256 != r.StackSHA256 {
		return empty, errors.New("instance plan mismatch")
	}
	byService := map[string][]string{}
	result := InstanceNetworkPlan{ReadOnly: true, StackSHA256: r.StackSHA256, InstancePlanSHA256: p.PlanSHA256, PolicySHA256: r.PolicySHA256, ProposedDefaultDeny: true, Instances: []string{}, Connections: []InstanceConnection{}}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			byService[i.Service] = append(byService[i.Service], i.ID)
			result.Instances = append(result.Instances, i.ID)
		}
	}
	sort.Strings(result.Instances)
	seen := map[InstanceConnection]bool{}
	for _, rule := range r.Rules {
		for _, a := range byService[rule.From] {
			for _, b := range byService[rule.To] {
				c := InstanceConnection{a, b, rule.Protocol, rule.Port}
				if a == b || seen[c] || len(result.Connections) >= 4096 {
					return empty, errors.New("invalid or excessive instance connection")
				}
				seen[c] = true
				result.Connections = append(result.Connections, c)
			}
		}
	}
	if len(result.Connections) != r.ProposedReplicaPortPairs || len(result.Instances) != p.InstanceCount {
		return empty, errors.New("instance network expansion mismatch")
	}
	sort.Slice(result.Connections, func(i, j int) bool {
		a, b := result.Connections[i], result.Connections[j]
		if a.FromInstance != b.FromInstance {
			return a.FromInstance < b.FromInstance
		}
		if a.ToInstance != b.ToInstance {
			return a.ToInstance < b.ToInstance
		}
		return a.Port < b.Port
	})
	raw, e := json.Marshal(result)
	if e != nil {
		return empty, e
	}
	result.NetworkPlanSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	return result, nil
}
