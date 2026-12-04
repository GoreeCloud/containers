package health

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func expectation() HTTPExpectation {
	return HTTPExpectation{"/ready", fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("ready"))), time.Second}
}
func TestHTTPVerification(t *testing.T) {
	p := expectation()
	for _, tc := range []struct {
		status, body string
		want         bool
	}{
		{"200 OK", "ready", true}, {"503 Service Unavailable", "ready", false}, {"200 OK", "wrong", false}, {"302 Redirect", "ready", false},
	} {
		raw := fmt.Sprintf("HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", tc.status, len(tc.body), tc.body)
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer b.Close()
			req := make([]byte, len("GET /ready HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n"))
			_, e := io.ReadFull(b, req)
			if e == nil {
				_, e = io.WriteString(b, raw)
			}
			done <- e
		}()
		r, e := Probe(context.Background(), a, p)
		if e != nil || r.ResponseVerified != tc.want {
			t.Fatal(r, e)
		}
		if e = <-done; e != nil {
			t.Fatal(e)
		}
	}
	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nready",
		"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nready",
		strings.Repeat("a", MaxResponse+1),
	} {
		if _, e := verify([]byte(raw), p); e == nil {
			t.Fatal("invalid response accepted")
		}
	}
}
func TestHTTPDeadlineAndInvalidPath(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := expectation()
	p.Timeout = 100 * time.Millisecond
	if _, e := Probe(context.Background(), a, p); e == nil {
		t.Fatal("blocked stream accepted")
	}
	a, b = net.Pipe()
	defer b.Close()
	p.Path = "/ready\r\nX: bad"
	if _, e := Probe(context.Background(), a, p); e == nil {
		t.Fatal("injected path accepted")
	}
}
func TestActualHTTPFixture(t *testing.T) {
	if os.Getenv("GC_HTTP_FIXTURE") != "1" {
		t.Skip("isolated fixture only")
	}
	// Fixed documentation address, only callable in the qualified private peer.
	ifaces, e := net.Interfaces()
	if e != nil || len(ifaces) != 2 {
		t.Fatal("private peer interfaces required")
	}
	names := map[string]bool{}
	for _, i := range ifaces {
		names[i.Name] = true
	}
	if !names["lo"] || !names["gcb"] {
		t.Fatal("private fixture peer required")
	}
	p := expectation()
	p.Timeout = 2 * time.Second
	r, e := ObserveWindow(context.Background(), p, Window{Samples: 3, SuccessThreshold: 1, FailureThreshold: 3, Interval: 100 * time.Millisecond}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", "192.0.2.1:15432")
	})
	if e != nil || r.State != "ready" || r.Completed != 3 || r.VerifiedResponses != 1 || r.FailedResponses != 2 || r.RestartAuthorized {
		t.Fatal(r, e)
	}

}

func TestCancellationClosesDedicatedStream(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	p := expectation()
	p.Timeout = 5 * time.Second
	ready := make(chan struct{})
	go func() {
		req := make([]byte, len("GET /ready HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n"))
		_, _ = io.ReadFull(b, req)
		close(ready)
		cancel()
	}()
	defer cancel()
	start := time.Now()
	r, e := Probe(ctx, a, p)
	if e == nil || r.ResponseVerified || time.Since(start) > time.Second {
		t.Fatal("cancelled probe not refused promptly", r, e)
	}
	<-ready
}
