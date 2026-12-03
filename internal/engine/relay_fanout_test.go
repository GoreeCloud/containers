package engine

import "testing"

func TestFanoutRouteValidation(t *testing.T) {
	a := PolicyRelayEndpoint{Alias: "127.77.0.1", Port: 15435, Service: "server"}
	b := PolicyRelayEndpoint{Alias: "127.77.0.2", Port: 15435, Service: "peer"}
	if !validFanout([]PolicyRelayEndpoint{a, b}) {
		t.Fatal("valid separate routes refused")
	}
	for _, x := range []PolicyRelayEndpoint{{Alias: a.Alias, Port: 15435, Service: "peer"}, {Alias: b.Alias, Port: 15435, Service: a.Service}, {Alias: b.Alias, Port: 1053, Service: b.Service}, {Alias: "192.0.2.1", Port: 15435, Service: b.Service}, {Alias: b.Alias, Port: 15435, Service: b.Service, Connections: 2}} {
		if validFanout([]PolicyRelayEndpoint{a, x}) {
			t.Fatal("invalid fanout admitted")
		}
	}
	if validFanout(nil) || validFanout([]PolicyRelayEndpoint{a}) || validFanout([]PolicyRelayEndpoint{a, b, a}) {
		t.Fatal("wrong route count accepted")
	}
}
