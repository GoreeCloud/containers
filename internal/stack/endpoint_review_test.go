package stack

import (
	"context"
	"errors"
	"testing"
)

func TestPolicyEndpointsDeduplicateAndObserve(t *testing.T) {
	p := InstanceNetworkPlan{Instances: []string{"a", "b", "c"}, Connections: []InstanceConnection{{"a", "c", "tcp", 5432}, {"b", "c", "tcp", 5432}, {"a", "b", "tcp", 8080}}}
	calls := 0
	total, ready, e := reviewPolicyEndpoints(context.Background(), p, func(_ context.Context, id string, port int) (bool, error) {
		calls++
		return id == "c" && port == 5432, nil
	})
	if e != nil || total != 2 || ready != 1 || calls != 4 {
		t.Fatal(total, ready, calls, e)
	}
}
func TestPolicyEndpointsFailClosed(t *testing.T) {
	p := InstanceNetworkPlan{Instances: []string{"a", "b"}, Connections: []InstanceConnection{{"a", "b", "tcp", 5432}}}
	calls := 0
	if _, _, e := reviewPolicyEndpoints(context.Background(), p, func(context.Context, string, int) (bool, error) { calls++; return calls == 1, nil }); e == nil {
		t.Fatal("changed observation accepted")
	}
	if _, _, e := reviewPolicyEndpoints(context.Background(), p, func(context.Context, string, int) (bool, error) { return false, errors.New("uncertain") }); e == nil {
		t.Fatal("unknown accepted")
	}
	p.Connections[0].ToInstance = "foreign"
	if _, _, e := reviewPolicyEndpoints(context.Background(), p, func(context.Context, string, int) (bool, error) { t.Fatal("unexpected observation"); return false, nil }); e == nil {
		t.Fatal("foreign target accepted")
	}
}
