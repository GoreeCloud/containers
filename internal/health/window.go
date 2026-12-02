package health

import (
	"context"
	"errors"
	"net"
	"time"
)

// Window defines one bounded foreground supervision interval. No restart,
// background job, arbitrary address or deployment authority is granted.
type Window struct {
	Samples          int
	SuccessThreshold int
	FailureThreshold int
	Interval         time.Duration
}
type WindowReport struct {
	Completed            int    `json:"completed"`
	VerifiedResponses    int    `json:"verifiedResponses"`
	FailedResponses      int    `json:"failedResponses"`
	UnavailableSamples   int    `json:"unavailableSamples"`
	ConsecutiveSuccesses int    `json:"consecutiveSuccesses"`
	ConsecutiveFailures  int    `json:"consecutiveFailures"`
	State                string `json:"state"`
	RestartAuthorized    bool   `json:"restartAuthorized"`
}

// Connect must supply a dedicated already-authorized stream, honor context
// cancellation and perform any required endpoint verification. It is never
// called after the bounded window has reached a terminal threshold.
type Connect func(context.Context) (net.Conn, error)

func ObserveWindow(ctx context.Context, p HTTPExpectation, w Window, connect Connect) (WindowReport, error) {
	r := WindowReport{State: "unknown"}
	if ctx == nil || connect == nil {
		return r, errors.New("context and authorized stream provider required")
	}
	if e := p.validate(); e != nil {
		return r, e
	}
	if w.Samples < 1 || w.Samples > 10 || w.SuccessThreshold < 1 || w.SuccessThreshold > w.Samples || w.FailureThreshold < 1 || w.FailureThreshold > w.Samples || w.Interval < 100*time.Millisecond || w.Interval > 2*time.Second {
		return r, errors.New("invalid bounded health window")
	}
	// Bound total worst-case connect+probe time including intervals.
	if time.Duration(w.Samples)*(p.Timeout+w.Interval) > 30*time.Second {
		return r, errors.New("health window exceeds total budget")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for i := 0; i < w.Samples; i++ {
		if e := ctx.Err(); e != nil {
			return r, e
		}
		sample, stop := context.WithTimeout(ctx, p.Timeout)
		conn, e := connect(sample)
		var obs Observation
		if e == nil && conn != nil {
			obs, e = Probe(sample, conn, p)
		} else {
			if conn != nil {
				conn.Close()
			}
			e = errors.New("authorized stream unavailable")
		}
		if sample.Err() != nil {
			e = sample.Err()
		}
		stop()
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if e != nil {
			// A failed transport, denied provider, timeout, or invalid framing
			// cannot establish that the application returned a negative response.
			r.UnavailableSamples++
			r.ConsecutiveSuccesses = 0
			r.ConsecutiveFailures = 0
			return r, errors.New("health response observation unavailable")
		}
		verified := obs.ResponseVerified
		r.Completed++
		if verified {
			r.VerifiedResponses++
			r.ConsecutiveSuccesses++
			r.ConsecutiveFailures = 0
		} else {
			r.FailedResponses++
			r.ConsecutiveFailures++
			r.ConsecutiveSuccesses = 0
		}
		if r.ConsecutiveSuccesses >= w.SuccessThreshold {
			r.State = "ready"
			return r, nil
		}
		if r.ConsecutiveFailures >= w.FailureThreshold {
			r.State = "unready"
			return r, nil
		}
		if i+1 < w.Samples {
			timer := time.NewTimer(w.Interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return r, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return r, nil
}
