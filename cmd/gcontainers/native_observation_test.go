package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/GoreeCloud/containers/internal/stack"
)

func TestNativeQualificationObservationGrammar(t *testing.T) {
	w := "/tmp/gc-vps-canary.Abcd1234"
	s := "stack-exercise-123"
	pin := "sha256:" + strings.Repeat("a", 64)
	args := []string{"observe", w, s, pin}
	if (nativeGrammar(args) == nil) != nativeObservationPreview {
		t.Fatal("observation profile mismatch")
	}
	for _, a := range [][]string{{"observe", w, s, "wrong"}, {"observe", w, "../other", pin}, {"observe", w, s, pin, "--confirm-local"}, {"observe", w + "/other", s, pin}} {
		if nativeGrammar(a) == nil {
			t.Fatal("invalid observation grammar")
		}
	}
}
func TestNativeQualificationObservationProjection(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	r := stack.LocalSessionReport{ReadOnly: true, ReceiptSHA256: pin, Expected: 3, Running: 2, Stopped: 1, BindingsObserved: true}
	o, e := projectNativeObservation(r, pin, nil)
	if e != nil || o.Expected != 3 || o.Running != 2 || o.Stopped != 1 || !o.ReadOnly || !o.BindingsObserved || o.AtomicSnapshot || o.IdentityIntegrationVerified || o.DeploymentAuthorized {
		t.Fatal(o, e)
	}
	b, e := json.Marshal(o)
	if e != nil || strings.Contains(string(b), pin) || strings.Contains(string(b), "receiptSHA256") {
		t.Fatal("receipt leaked")
	}
	for _, mut := range []func(*stack.LocalSessionReport){
		func(r *stack.LocalSessionReport) { r.ReceiptSHA256 = "wrong" },
		func(r *stack.LocalSessionReport) { r.ReadOnly = false },
		func(r *stack.LocalSessionReport) { r.Pending = true },
		func(r *stack.LocalSessionReport) { r.RecoveryReviewRequired = true },
		func(r *stack.LocalSessionReport) { r.BindingsObserved = false },
		func(r *stack.LocalSessionReport) { r.DeploymentAuthorized = true },
		func(r *stack.LocalSessionReport) { r.Expected = 4 },
		func(r *stack.LocalSessionReport) { r.Running = -1 },
		func(r *stack.LocalSessionReport) { r.Stopped = 0 },
		func(r *stack.LocalSessionReport) { r.CleanupVerified = true },
	} {
		bad := r
		mut(&bad)
		if o, e := projectNativeObservation(bad, pin, nil); e == nil || o != (NativeObservation{}) {
			t.Fatal("invalid report accepted")
		}
	}
	if o, e := projectNativeObservation(r, pin, errors.New("private")); e == nil || o != (NativeObservation{}) || strings.Contains(e.Error(), "private") {
		t.Fatal("failed report exposed")
	}
}
