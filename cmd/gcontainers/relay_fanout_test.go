package main

import (
	"io"
	"reflect"
	"testing"
)

func TestFanoutExecutionDisabled(t *testing.T) {
	if e := relayFanout(nil, io.Discard); e == nil {
		t.Fatal("unqualified fanout enabled")
	}
}

func TestFanoutFixtureIDs(t *testing.T) {
	a, e := fanoutFixtureIDs("/tmp/gcontainers-smoke.AbC123xY")
	if e != nil || !reflect.DeepEqual(a, []string{"gc-fanout-b504803dd5813d98-client", "gc-fanout-b504803dd5813d98-server", "gc-fanout-b504803dd5813d98-peer"}) {
		t.Fatal(a, e)
	}
	b, e := fanoutFixtureIDs("/tmp/gcontainers-smoke.abC123xY")
	if e != nil || reflect.DeepEqual(a, b) {
		t.Fatal("distinct fixture collision")
	}
	for _, p := range []string{"/tmp/gcontainers-smoke.bad", "/tmp/gcontainers-smoke.12345678/..", "/var/gcontainers-smoke.AbC123xY", "/tmp/gcontainers-smoke.abc-1234", "/tmp/gcontainers-smoke.abcdefgh/"} {
		if _, e := fanoutFixtureIDs(p); e == nil {
			t.Fatal("invalid fixture accepted", p)
		}
	}
}
