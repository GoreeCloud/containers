package engine

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestPairExactBoundedMessages(t *testing.T) {
	for _, v := range []struct {
		msg string
		ok  bool
	}{{pairRequest, true}, {strings.Repeat("x", len(pairRequest)), false}, {"short", false}} {
		a, b := net.Pipe()
		_ = a.SetDeadline(time.Now().Add(time.Second))
		_ = b.SetDeadline(time.Now().Add(time.Second))
		done := make(chan error, 1)
		go func() { done <- pairWrite(b, v.msg); b.Close() }()
		e := pairRead(a, pairRequest)
		a.Close()
		_ = <-done
		if (e == nil) != v.ok {
			t.Fatalf("unexpected result: %v", e)
		}
	}
}
