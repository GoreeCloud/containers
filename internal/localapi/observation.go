package localapi

import (
	"context"
	"encoding/json"
	"errors"
)

// PreviewObservation is an aggregate from one private development runtime.
// It intentionally carries neither an enrolled host identity nor engine
// version. It is NOT a managementcontract.Observation: same-UID preview
// data cannot establish authenticated remote or installed Stable state.
type PreviewObservation struct {
	Scope                                       string
	Total, Running, Created, Stopped, Uncertain int
	RecoveryRequired                            bool
}

// ObservePreview reuses the existing private Unix peer and strict schema
// validation. No caller-selected method or endpoint, no transport listener,
// no mutations, and no fallback to Docker or host-wide inventory.
func ObservePreview(ctx context.Context, socket string) (PreviewObservation, error) {
	raw, status, err := Query(ctx, socket, "runtime-summary")
	if err != nil {
		return PreviewObservation{}, errors.New("local preview observation unavailable")
	}
	return projectPreview(raw, status)
}

func projectPreview(raw []byte, status int) (PreviewObservation, error) {
	fail := func() (PreviewObservation, error) {
		return PreviewObservation{}, errors.New("local preview observation unavailable")
	}
	if len(raw) > 16384 || (status != 200 && status != 409) {
		return fail()
	}
	verified, err := validateResponse(raw, "runtime-summary", status)
	if err != nil {
		return fail()
	}
	var r runtimeSummary
	if json.Unmarshal(verified, &r) != nil {
		return fail()
	}
	return PreviewObservation{Scope: "private-local-development-preview", Total: r.Total, Running: r.Running,
		Created: r.Created, Stopped: r.Stopped, Uncertain: r.Uncertain, RecoveryRequired: r.RecoveryRequired}, nil
}
