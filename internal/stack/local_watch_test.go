package stack

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLocalWatchFailsClosed(t *testing.T) {
	valid := LocalSessionReport{ReadOnly: true, Expected: 3, Running: 3, BindingsObserved: true}
	for _, c := range []struct {
		name string
		r    LocalSessionReport
		err  error
		pass bool
	}{
		{"valid", valid, nil, true}, {"stopped", LocalSessionReport{ReadOnly: true, Expected: 3, Running: 2, Stopped: 1, BindingsObserved: true}, nil, false}, {"unbound", LocalSessionReport{ReadOnly: true, Expected: 3, Running: 3}, nil, false}, {"inconsistent", LocalSessionReport{ReadOnly: true, Expected: 3, Running: 4, BindingsObserved: true}, nil, false}, {"error", valid, errors.New("private detail"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := 0
			e := watchLocal(context.Background(), 1, time.Second, func(context.Context) (LocalSessionReport, error) { return c.r, c.err }, func(s LocalWatchSample) error {
				n++
				if s.AllRunningObserved != c.pass || s.ReviewRequired == c.pass || s.HealthVerified || s.AutoRestart || s.DeploymentAuthorized {
					t.Fatalf("unexpected sample %+v", s)
				}
				return nil
			})
			if (e == nil) != c.pass || n != 1 {
				t.Fatal(e, n)
			}
		})
	}
}
func TestLocalWatchCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	e := watchLocal(ctx, 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		return LocalSessionReport{ReadOnly: true, Expected: 1, Running: 1, BindingsObserved: true}, nil
	}, func(s LocalWatchSample) error { n++; cancel(); return nil })
	if !errors.Is(e, context.Canceled) || n != 1 {
		t.Fatal(e, n)
	}
}

func TestLocalWatchRejectsExpiredObservation(t *testing.T) {
	n := 0
	e := watchLocalWithTimeout(context.Background(), 1, time.Second, time.Millisecond, func(ctx context.Context) (LocalSessionReport, error) {
		<-ctx.Done()
		return LocalSessionReport{ReadOnly: true, Expected: 1, Running: 1, BindingsObserved: true}, nil
	}, func(s LocalWatchSample) error {
		n++
		if !s.ReviewRequired || s.AllRunningObserved || s.BindingsObserved {
			t.Fatalf("expired observation accepted: %+v", s)
		}
		return nil
	})
	if e == nil || n != 1 {
		t.Fatal(e, n)
	}
}

func TestLocalWatchRejectsUnsafeReports(t *testing.T) {
	valid := LocalSessionReport{ReadOnly: true, Expected: 1, Running: 1, BindingsObserved: true}
	for _, mutate := range []func(*LocalSessionReport){
		func(r *LocalSessionReport) { r.Pending = true },
		func(r *LocalSessionReport) { r.RecoveryReviewRequired = true },
		func(r *LocalSessionReport) { r.ReadOnly = false },
		func(r *LocalSessionReport) { r.Running = int(^uint(0) >> 1); r.Stopped = int(^uint(0) >> 1) },
	} {
		r := valid
		mutate(&r)
		n := 0
		e := watchLocal(context.Background(), 1, time.Second, func(context.Context) (LocalSessionReport, error) { return r, nil }, func(s LocalWatchSample) error {
			n++
			if !s.ReviewRequired || s.AllRunningObserved || s.BindingsObserved || s.Expected != 0 {
				t.Fatalf("unsafe report accepted: %+v", s)
			}
			return nil
		})
		if e == nil || n != 1 {
			t.Fatal(e, n)
		}
	}
}

func TestLocalWatchFinalSampleCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	e := watchLocal(ctx, 1, time.Second, func(context.Context) (LocalSessionReport, error) {
		return LocalSessionReport{ReadOnly: true, Expected: 1, Running: 1, BindingsObserved: true}, nil
	}, func(s LocalWatchSample) error {
		n++
		cancel()
		return nil
	})
	if !errors.Is(e, context.Canceled) || n != 1 {
		t.Fatal(e, n)
	}
}

func TestLocalWatchDeliveryFailureDoesNotContinue(t *testing.T) {
	sentinel := errors.New("output failure")
	n := 0
	e := watchLocal(context.Background(), 2, time.Second, func(context.Context) (LocalSessionReport, error) {
		n++
		return LocalSessionReport{ReadOnly: true, Expected: 1, Running: 1, BindingsObserved: true}, nil
	}, func(LocalWatchSample) error { return sentinel })
	if !errors.Is(e, sentinel) || n != 1 {
		t.Fatal(e, n)
	}
}
