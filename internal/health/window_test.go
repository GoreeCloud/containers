package health

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func syntheticConnect(t *testing.T, results []bool, calls *int) Connect {
	return func(ctx context.Context) (net.Conn, error) {
		n := *calls
		*calls++
		if n >= len(results) {
			return nil, fmt.Errorf("unexpected extra sample")
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			req := make([]byte, len("GET /ready HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n"))
			if _, e := io.ReadFull(b, req); e != nil {
				return
			}
			body := "wrong"
			if results[n] {
				body = "ready"
			}
			fmt.Fprintf(b, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		}()
		return a, nil
	}
}
func TestWindowThresholds(t *testing.T) {
	for _, c := range []struct {
		samples []bool
		state   string
		count   int
	}{
		{[]bool{false, true, true, true}, "ready", 3}, {[]bool{true, false, false, true}, "unready", 3}, {[]bool{true, false, true, false}, "unknown", 4},
	} {
		calls := 0
		r, e := ObserveWindow(context.Background(), expectation(), Window{4, 2, 2, 100 * time.Millisecond}, syntheticConnect(t, c.samples, &calls))
		if e != nil || r.State != c.state || r.Completed != c.count || calls != c.count || r.RestartAuthorized {
			t.Fatal(r, calls, e)
		}
	}
}
func TestWindowCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	r, e := ObserveWindow(ctx, expectation(), Window{3, 2, 2, 100 * time.Millisecond}, func(context.Context) (net.Conn, error) { calls++; cancel(); return nil, context.Canceled })
	if e == nil || r.State != "unknown" || r.Completed != 0 || calls != 1 {
		t.Fatal(r, calls, e)
	}
}

func TestWindowInvalidBudget(t *testing.T) {
	calls := 0
	p := expectation()
	p.Timeout = 5 * time.Second
	r, e := ObserveWindow(context.Background(), p, Window{10, 2, 2, time.Second}, syntheticConnect(t, []bool{true}, &calls))
	if e == nil || r.State != "unknown" || calls != 0 {
		t.Fatal(r, e, calls)
	}
}
