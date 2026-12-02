package engine

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/GoreeCloud/containers/internal/bundle"
)

// Host identities are internal to the session's reserved-mapping census.
// They are never serialized in the user-facing report.
type BoundConfinement struct {
	UID uint32 `json:"-"`
	GID uint32 `json:"-"`
}

func delegatedIDs(raw string) (BoundConfinement, error) {
	var ids BoundConfinement
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "Uid" && key != "Gid") {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 4 {
			return BoundConfinement{}, errors.New("invalid delegated identity observation")
		}
		n, e := strconv.ParseUint(fields[0], 10, 32)
		if e != nil || n < 65536 || n >= uint64(^uint32(0)) {
			return BoundConfinement{}, errors.New("subordinate identity required")
		}
		if key == "Uid" {
			ids.UID = uint32(n)
		} else {
			ids.GID = uint32(n)
		}
	}
	if ids.UID == 0 || ids.GID == 0 {
		return BoundConfinement{}, errors.New("missing delegated identity")
	}
	if _, e := observeDelegatedStatus(raw, ids.UID, ids.GID); e != nil {
		return BoundConfinement{}, e
	}
	return ids, nil
}

// ObserveBoundConfinement compares a live receipt generation with expected
// resource limits independently supplied by the matched instance plan.
// It verifies readback, not application readiness or security certification.
func (e *Engine) ObserveBoundConfinement(ctx context.Context, want InstanceBinding, cpuMilli, memoryBytes int64) (BoundConfinement, error) {
	var result BoundConfinement
	if cpuMilli < 10 || cpuMilli > 64000 || memoryBytes < 16<<20 || memoryBytes > 64<<30 {
		return result, errors.New("invalid expected resource limits")
	}
	limits := &bundle.Resources{CPU: &bundle.CPUResources{Quota: cpuMilli * 100, Period: 100000}, Memory: &bundle.MemoryResources{Limit: memoryBytes}, Pids: &bundle.PIDResources{Limit: 32}}
	err := e.mutate(ctx, want.ID, func() error {
		state, b, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || state.Status != "running" || !sameBinding(want, b, "running") {
			return errors.New("live reviewed binding required")
		}
		proc, err := os.OpenRoot("/proc/" + strconv.FormatInt(state.PID, 10))
		if err != nil {
			return errors.New("bound process unavailable")
		}
		defer proc.Close()
		read := func() (BoundConfinement, error) {
			raw, err := boundedKernelRead(proc, "status")
			if err != nil {
				return BoundConfinement{}, err
			}
			ids, err := delegatedIDs(raw)
			if err != nil {
				return BoundConfinement{}, err
			}
			if err = verifyResourceLimits(ctx, state, limits); err != nil {
				return BoundConfinement{}, err
			}
			return ids, nil
		}
		first, err := read()
		if err != nil {
			return err
		}
		second, err := read()
		if err != nil || first != second {
			return errors.New("confinement observation changed")
		}
		after, confirmed, err := e.boundState(ctx, want.ID, want.Bundle)
		if err != nil || after != state || !sameBinding(want, confirmed, "running") {
			return errors.New("bound process changed during confinement review")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		result = first
		return nil
	})
	if err != nil {
		return BoundConfinement{}, err
	}
	return result, nil
}
