package lifecycle

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWaiting(t *testing.T) {
	code := func(n uint32) *uint32 { return &n }
	for name, c := range map[string]struct {
		x    Container
		want bool
	}{
		"never asked to":            {Container{State: "stopped", Restart: "no"}, false},
		"always, failed":            {Container{State: "stopped", Restart: "always", ExitCode: code(1)}, true},
		"always, ended well":        {Container{State: "stopped", Restart: "always", ExitCode: code(0)}, true},
		"always, computer restart":  {Container{State: "stopped", Restart: "always"}, true},
		"always, half started":      {Container{State: "created", Restart: "always"}, true},
		"always, running":           {Container{State: "running", Restart: "always"}, false},
		"always, paused":            {Container{State: "paused", Restart: "always"}, false},
		"always, unknown":           {Container{State: "unknown", Restart: "always"}, false},
		"always, stopped by person": {Container{State: "stopped", Restart: "always", Rests: restsStopped}, false},
		"on failure, failed":        {Container{State: "stopped", Restart: "on-failure", ExitCode: code(137)}, true},
		"on failure, ended well":    {Container{State: "stopped", Restart: "on-failure", ExitCode: code(0)}, false},
		"on failure, restart":       {Container{State: "stopped", Restart: "on-failure"}, true},
		"on failure, finished":      {Container{State: "stopped", Restart: "on-failure", Rests: restsFinished}, false},
		"a rule of the future":      {Container{State: "stopped", Restart: "sometimes"}, false},
	} {
		c.x.Managed = true
		if got := c.x.waiting(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		if c.x.Managed = false; c.x.waiting() {
			t.Errorf("%s: a container of someone else would be started", name)
		}
	}
}

func TestWaitsLongerWhileItFails(t *testing.T) {
	now := time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)
	x := Container{}
	k := &try{wait: firstWait}
	if d := k.due(x, now); !d.Equal(now) {
		t.Error("after a restart of the computer it should start at once, not at", d)
	}
	// Fails at once, every time.
	var waits []time.Duration
	for range 12 {
		k.tried(now)
		end := now.Add(100 * time.Millisecond)
		x.ExitedAt = &end
		waits = append(waits, k.due(x, end).Sub(end))
		now = end.Add(waits[len(waits)-1])
	}
	for i, w := range waits {
		if want := min(time.Second<<(i+1), longest); w != want {
			t.Errorf("wait %d is %v, not %v", i, w, want)
		}
	}
	// Runs for a while, then fails: that is a new problem.
	k.tried(now)
	end := now.Add(settled)
	x.ExitedAt = &end
	if d := k.due(x, end).Sub(end); d != firstWait {
		t.Error("after a long run it waited", d)
	}
	// A start that fails leaves no end to count from.
	x.ExitedAt = nil
	k = &try{wait: firstWait}
	k.tried(now)
	if d := k.due(x, now).Sub(now); d != 2*firstWait {
		t.Error("after a failed start it waits", d)
	}
	// The clock was set back by a day.
	later := now.Add(24 * time.Hour)
	x.ExitedAt = &later
	if d := (&try{wait: firstWait}).due(x, now).Sub(now); d != firstWait {
		t.Error("after a change of the clock it waits", d)
	}
}

func TestBrief(t *testing.T) {
	if got := brief(errors.New("one\n two\t\xff")); got != "one two ?" {
		t.Errorf("%q", got)
	}
	// The engine's store takes 4096 bytes for a name and its value.
	if got := brief(errors.New(strings.Repeat("\u00e9", 9000))); len(got)+len(labelProblem) > 4096 || !strings.HasSuffix(got, "...") {
		t.Error(len(got))
	}
}
