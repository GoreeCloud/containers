package managementcontract

import (
	"context"
	"github.com/GoreeCloud/containers/internal/nativeobservation"
	"time"
)

// NativeSessionObservation is distinct from a whole-host observation. Source
// identity, exact request binding and original receipt retention must be
// established by a separately reviewed adapter, not inferred from JSON.
type NativeSessionObservation struct {
	Host, Request, Resource string
	Observed                time.Time
	Report                  nativeobservation.Report
}

type NativeSessionReader interface {
	ReadNativeSession(context.Context, Binding) (NativeSessionObservation, error)
}

type NativeSessionContract struct {
	Identity, Mesh, Privacy, Security Gate
	Reader                            NativeSessionReader
}

func (c NativeSessionContract) Read(ctx context.Context, b Binding) (NativeSessionObservation, error) {
	if c.Reader == nil || b.Kind != NativeSession {
		return NativeSessionObservation{}, ErrUnavailable
	}
	return guardedRead(ctx, b, []Gate{c.Identity, c.Mesh, c.Privacy, c.Security}, c.Reader.ReadNativeSession,
		func(o NativeSessionObservation, b Binding, start, end time.Time) bool {
			return o.Host == b.Host && o.Request == b.Request && o.Resource == b.Resource && !o.Observed.Before(start) && !o.Observed.After(end) && o.Report.Valid()
		})
}
