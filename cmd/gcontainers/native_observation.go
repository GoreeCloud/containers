package main

import (
	"errors"
	"github.com/GoreeCloud/containers/internal/stack"
)

// NativeObservation is a minimized observation of ONE receipt-bound session.
// It is not a host-wide census, enrollment, authenticated remote response,
// health proof or deployment authorization. No original receipt leaves the
// projection boundary. Any uncertain or failed status yields no data.
type NativeObservation struct {
	Scope                       string `json:"scope"`
	ReadOnly                    bool   `json:"readOnly"`
	Expected                    int    `json:"expected"`
	Running                     int    `json:"running"`
	Stopped                     int    `json:"stopped"`
	BindingsObserved            bool   `json:"bindingsObserved"`
	AtomicSnapshot              bool   `json:"atomicSnapshot"`
	IdentityIntegrationVerified bool   `json:"identityIntegrationVerified"`
	DeploymentAuthorized        bool   `json:"deploymentAuthorized"`
}

func projectNativeObservation(r stack.LocalSessionReport, pin string, statusErr error) (NativeObservation, error) {
	if statusErr != nil || !nativePin.MatchString(pin) || r.ReceiptSHA256 != pin ||
		!r.ReadOnly || !r.BindingsObserved || r.Pending || r.RecoveryReviewRequired ||
		r.DeploymentAuthorized || r.CleanupVerified || r.StartFinalized ||
		r.StopResumeChecksPassed || r.StartFinalizationChecksPassed ||
		r.TerminalCleanupChecksPassed || r.MissingProcessAbsent != 0 ||
		r.Expected < 1 || r.Expected > 3 || r.Running < 0 || r.Running > r.Expected ||
		r.Stopped < 0 || r.Stopped > r.Expected || r.Running+r.Stopped != r.Expected {
		return NativeObservation{}, errors.New("receipt-bound native observation unavailable")
	}
	return NativeObservation{Scope: "native-receipt-bound-development-preview", ReadOnly: true,
		Expected: r.Expected, Running: r.Running, Stopped: r.Stopped, BindingsObserved: true}, nil
}
