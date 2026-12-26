package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	containerd "github.com/containerd/containerd/v2/client"

	"github.com/GoreeCloud/containers/workload"
)

const (
	restsStopped  = "stopped"
	restsFinished = "finished"

	firstWait = time.Second     // before a program starts again
	longest   = 5 * time.Minute // doubled up to this while it keeps failing
	settled   = time.Minute     // running this long counts as a success
	lookEvery = 10 * time.Second
	endAll    = 15 * time.Second // for all programs to end when the engine does
	maxReason = 500
)

// waiting reports whether a container starts again by itself.
func (x Container) waiting() bool {
	return x.Managed && (x.State == "stopped" || x.State == "created") && x.Rests == "" &&
		(x.Restart == workload.RestartAlways || x.Restart == workload.RestartOnFailure && !x.finished())
}

// finished reports whether a program ended well by itself. After a restart of
// the engine that is no longer known, so it is noted while it is.
func (x Container) finished() bool {
	return x.Restart == workload.RestartOnFailure && x.State == "stopped" && x.ExitCode != nil && *x.ExitCode == 0
}

// again forgets what kept a container from starting by itself.
func again(ctx context.Context, x containerd.Container, s Container) error {
	if s.Restart == "no" || s.Rests == "" && s.Problem == "" && s.Restarts == 0 {
		return nil
	}
	_, err := x.SetLabels(ctx, map[string]string{labelRests: "", labelProblem: "", labelCount: ""})
	return err
}

// try remembers how often a container was started again of late.
type try struct {
	created time.Time // tells a new container from an old one of the same name
	started time.Time
	wait    time.Duration
	count   int
}

// due says when a waiting container may start. The first time after the
// engine or the computer restarted, that is at once.
func (t *try) due(x Container, now time.Time) time.Time {
	from := t.started
	if x.ExitedAt != nil {
		from = *x.ExitedAt
		if from.After(now) {
			from = now // the clock was set back
		}
		if from.Sub(t.started) >= settled {
			t.wait = firstWait
		}
	} else if t.started.IsZero() {
		return now
	}
	return from.Add(t.wait)
}

func (t *try) tried(now time.Time) {
	t.started, t.wait = now, min(t.wait*2, longest)
}

// Keeper starts containers again that should be running.
type Keeper struct {
	lock  func(context.Context, func() error) error
	say   func(string)
	tries map[string]*try
}

// NewKeeper takes turns with other commands through lock.
func NewKeeper(lock func(context.Context, func() error) error, say func(string)) *Keeper {
	return &Keeper{lock, say, map[string]*try{}}
}

// Watch keeps containers running until ctx ends or the engine is gone. What it
// does follows from what it sees, not from what it was told, so a message that
// is lost only costs a few seconds.
func (k *Keeper) Watch(ctx context.Context, c *Client) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, errs := c.c.Subscribe(ctx, `topic=="/tasks/exit"`)
	for {
		next, err := k.tend(ctx, c)
		if err != nil {
			return err
		}
		timer := time.NewTimer(next)
		select {
		case <-events:
		case <-timer.C:
		case err := <-errs:
			timer.Stop()
			return err
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		timer.Stop()
	}
}

// tend looks at every container once and says when to look again.
func (k *Keeper) tend(ctx context.Context, c *Client) (time.Duration, error) {
	all, err := c.List(ctx)
	if err != nil {
		return 0, err
	}
	next, here := lookEvery, map[string]*try{}
	for _, x := range all {
		if !x.Managed || x.Restart == "no" || x.Rests != "" {
			continue
		}
		if x.State == "running" && x.Restarts == 0 {
			continue // started by a person, so its past does not count
		}
		t := k.tries[x.Name]
		if t == nil || !t.created.Equal(x.Created) || x.Restarts < t.count {
			t = &try{created: x.Created, wait: firstWait}
		}
		here[x.Name], t.count = t, x.Restarts
		if x.finished() {
			if err := k.lock(ctx, func() error { return c.finish(ctx, x.Name) }); err != nil && ctx.Err() == nil {
				k.say(fmt.Sprintf("%s: %v", x.Name, err))
			}
			continue
		}
		if !x.Waiting {
			continue
		}
		if d := time.Until(t.due(x, time.Now())); d > 0 {
			next = min(next, d)
			continue
		}
		did := false
		err := k.lock(ctx, func() (err error) { did, err = c.startAgain(ctx, x.Name); return err })
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if did || err != nil {
			t.tried(time.Now())
			next = min(next, t.wait)
		}
		if err != nil {
			k.say(fmt.Sprintf("%s could not start again: %v", x.Name, err))
		} else if did {
			k.say(x.Name + " was started again")
		}
	}
	k.tries = here
	return next, nil
}

// finish notes that a program ended well, for when the engine has forgotten.
func (c *Client) finish(ctx context.Context, name string) error {
	ctx, cancel := within(ctx)
	defer cancel()
	x, err := c.load(ctx, name)
	if err != nil {
		return ignoreMissing(err)
	}
	if s, err := c.state(ctx, x.c); err != nil || !s.finished() || s.Rests != "" {
		return err
	}
	_, err = x.c.SetLabels(ctx, map[string]string{labelRests: restsFinished})
	return err
}

// startAgain starts a container if it is still waiting for that. Another
// command may have come first.
func (c *Client) startAgain(ctx context.Context, name string) (bool, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	x, err := c.load(ctx, name)
	if err != nil {
		return false, ignoreMissing(err)
	}
	s, err := c.state(ctx, x.c)
	if err != nil || !s.Waiting {
		return false, err
	}
	if err = c.volumesThere(ctx, x.c); err == nil {
		if err = discard(ctx, x.c); err == nil {
			err = c.start(ctx, x.c, s.Ports)
		}
	}
	note := map[string]string{labelProblem: "", labelCount: strconv.Itoa(s.Restarts + 1)}
	if err != nil {
		note = map[string]string{labelProblem: brief(err)}
		clean, done := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer done()
		_, e := x.c.SetLabels(clean, note)
		return true, errors.Join(err, discard(clean, x.c), e)
	}
	_, err = x.c.SetLabels(ctx, note)
	return true, err
}

func brief(err error) string {
	s := strings.Join(strings.Fields(strings.ToValidUTF8(err.Error(), "?")), " ")
	if r := []rune(s); len(r) > maxReason {
		s = string(r[:maxReason]) + "..."
	}
	return s
}

// volumesThere names a volume that has disappeared. A container must not come
// back without its files as if nothing had happened.
func (c *Client) volumesThere(ctx context.Context, x containerd.Container) error {
	s, err := x.Spec(ctx)
	if err != nil {
		return err
	}
	for _, m := range s.Mounts {
		if rel, ok := strings.CutPrefix(m.Source, c.volumes.Dir()+"/"); ok {
			name, _, _ := strings.Cut(rel, "/")
			if _, err := c.volumes.Read(name); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("volume %s has disappeared; restore it from a backup", name)
			} else if err != nil {
				return err
			}
		}
	}
	return nil
}

// StopAll lets every program end properly before the engine does. None is
// marked as stopped by a person, so they start again with the engine.
func (c *Client) StopAll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, endAll)
	defer cancel()
	busy, err := c.Running(ctx)
	if err != nil {
		return err
	}
	var wait sync.WaitGroup
	for _, name := range busy {
		wait.Go(func() { c.Stop(ctx, name, false) })
	}
	wait.Wait()
	return nil
}
