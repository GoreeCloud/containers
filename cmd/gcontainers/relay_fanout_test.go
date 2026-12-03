package main

import (
	"io"
	"testing"
)

func TestFanoutExecutionDisabled(t *testing.T) {
	if e := relayFanout(nil, io.Discard); e == nil {
		t.Fatal("unqualified fanout enabled")
	}
}
