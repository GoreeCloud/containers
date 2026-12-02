package stack

import (
	"github.com/GoreeCloud/containers/internal/engine"
	"strings"
	"testing"
)

func TestMatchReceiptNetworkPlan(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	a, b := "gc-"+strings.Repeat("a", 40), "gc-"+strings.Repeat("b", 40)
	r := localReceipt{PlanSHA256: pin, Bindings: map[string]engine.InstanceBinding{a: {}, b: {}}}
	p := InstanceNetworkPlan{InstancePlanSHA256: pin, NetworkPlanSHA256: pin, Instances: []string{a, b}, Connections: []InstanceConnection{{a, b, "tcp", 5432}}}
	if e := matchReceiptNetworkPlan(r, p); e != nil {
		t.Fatal(e)
	}
	p.Instances = []string{a, a}
	if e := matchReceiptNetworkPlan(r, p); e == nil {
		t.Fatal("duplicate admitted")
	}
	p.Instances = []string{a, b}
	p.Connections[0].ToInstance = "unexpected"
	if e := matchReceiptNetworkPlan(r, p); e == nil {
		t.Fatal("foreign connection admitted")
	}
	p.Connections[0].ToInstance = b
	p.InstancePlanSHA256 = "sha256:" + strings.Repeat("b", 64)
	if e := matchReceiptNetworkPlan(r, p); e == nil {
		t.Fatal("stale plan admitted")
	}
}
