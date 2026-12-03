package main

import "testing"

func TestRelayFixturePairMatches(t *testing.T) {
	for _, c := range []struct {
		name, parent, source, target string
		policy, want                 bool
	}{
		{"policy exact", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-client-abcd1234", "gc-pair-server-abcd1234", true, true},
		{"legacy exact", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-client", "gc-pair-server", false, true},
		{"old policy IDs", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-client", "gc-pair-server", true, false},
		{"different generation", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-client-abcd1234", "gc-pair-server-abcd1235", true, false},
		{"swapped", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-server-abcd1234", "gc-pair-client-abcd1234", true, false},
		{"malformed workspace", "/tmp/gcontainers-smoke.AbCd12345", "gc-pair-client-abcd12345", "gc-pair-server-abcd12345", true, false},
		{"arbitrary IDs", "/tmp/gcontainers-smoke.AbCd1234", "production", "database", true, false},
		{"legacy generation", "/tmp/gcontainers-smoke.AbCd1234", "gc-pair-client-abcd1234", "gc-pair-server-abcd1234", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := relayFixturePairMatches(c.parent, c.source, c.target, c.policy); got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}
