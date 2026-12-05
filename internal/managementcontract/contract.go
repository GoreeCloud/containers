// Package managementcontract is an inert, in-process development boundary.
// It is not wired to any transport, CLI, installed engine or production policy.
// All integrations must independently authorize each exact observation.
package managementcontract

import (
	"context"
	"errors"
	"regexp"
	"time"
)

var ErrUnavailable = errors.New("management observation unavailable")
var identifier = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
var version = regexp.MustCompile("^[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}$")

// Binding is supplied by a trusted future gateway, never parsed from client
// claims. Session is an opaque reference, not a credential or log field.
type Binding struct {
	Session, Host, Request string
	Kind, Resource         string
	Expires                time.Time
}
type Gate interface {
	AllowRead(context.Context, Binding) (bool, error)
}
type Observation struct {
	Host, Request, Version                      string
	Observed                                    time.Time
	Available                                   bool
	Total, Running, Created, Stopped, Uncertain int
	RecoveryRequired                            bool
}
type Reader interface {
	Read(context.Context, Binding) (Observation, error)
}
type Contract struct {
	Identity, Mesh, Privacy, Security Gate
	Reader                            Reader
}

const HostInventory = "host-inventory"
const NativeSession = "native-session"

func validBinding(b Binding, now time.Time) bool {
	if !((b.Kind == HostInventory && b.Resource == "") || (b.Kind == NativeSession && identifier.MatchString(b.Resource))) {
		return false
	}
	return identifier.MatchString(b.Session) && identifier.MatchString(b.Host) &&
		identifier.MatchString(b.Request) && b.Expires.After(now)
}
func validObservation(o Observation, b Binding, start, end time.Time) bool {
	if !o.Available || o.Host != b.Host || o.Request != b.Request ||
		!version.MatchString(o.Version) || o.Observed.Before(start) || o.Observed.After(end) {
		return false
	}
	for _, n := range []int{o.Total, o.Running, o.Created, o.Stopped, o.Uncertain} {
		if n < 0 || n > 128 {
			return false
		}
	}
	return o.Total == o.Running+o.Created+o.Stopped+o.Uncertain &&
		o.RecoveryRequired == (o.Uncertain > 0)
}

// guardedRead centralizes independent pre/post gates for distinct observation
// types. It never converts a one-session observation into a host-wide census.
func guardedRead[T any](ctx context.Context, b Binding, gates []Gate, read func(context.Context, Binding) (T, error), valid func(T, Binding, time.Time, time.Time) bool) (T, error) {
	fail := func() (T, error) { var zero T; return zero, ErrUnavailable }
	if ctx == nil || read == nil || !validBinding(b, time.Now()) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	allowed := func() bool {
		for _, g := range gates {
			if g == nil || ctx.Err() != nil || !validBinding(b, time.Now()) {
				return false
			}
			ok, err := g.AllowRead(ctx, b)
			if err != nil || !ok {
				return false
			}
		}
		return ctx.Err() == nil && validBinding(b, time.Now())
	}
	if !allowed() {
		return fail()
	}
	start := time.Now()
	o, err := read(ctx, b)
	if err != nil || ctx.Err() != nil || !valid(o, b, start, time.Now()) || !allowed() {
		return fail()
	}
	return o, nil
}

// Read performs pre- and post-observation checks. No authorization is inferred
// from a successful fixture or a client-provided flag. Callers must supply
// real, reviewed gates before this can become a live integration.
func (c Contract) Read(ctx context.Context, b Binding) (Observation, error) {
	if c.Reader == nil || b.Kind != HostInventory {
		return Observation{}, ErrUnavailable
	}
	return guardedRead(ctx, b, []Gate{c.Identity, c.Mesh, c.Privacy, c.Security}, c.Reader.Read, validObservation)
}
