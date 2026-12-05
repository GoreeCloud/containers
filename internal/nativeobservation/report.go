// Package nativeobservation defines the minimized, one-session development
// observation shared by the native CLI and future reviewed adapters.
// It is not a host census, proof of source identity or authorization.
package nativeobservation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const Scope = "native-receipt-bound-development-preview"
const MaxBytes = 2048

var ErrUnavailable = errors.New("native session observation unavailable")

type Report struct {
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

func (r Report) Valid() bool {
	return r.Scope == Scope && r.ReadOnly && r.BindingsObserved &&
		!r.AtomicSnapshot && !r.IdentityIntegrationVerified && !r.DeploymentAuthorized &&
		r.Expected >= 1 && r.Expected <= 3 && r.Running >= 0 && r.Running <= r.Expected &&
		r.Stopped >= 0 && r.Stopped <= r.Expected && r.Running+r.Stopped == r.Expected
}

// Decode rejects ambiguous/unknown/missing keys, null, unexpected types,
// trailing objects and overlong data before returning any counts. Accepts
// only the exact local preview schema, not a remote response or health proof.
func Decode(raw []byte) (Report, error) {
	fail := func() (Report, error) { return Report{}, ErrUnavailable }
	if len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return fail()
	}
	var r Report
	fields := map[string]any{
		"scope": &r.Scope, "readOnly": &r.ReadOnly, "expected": &r.Expected,
		"running": &r.Running, "stopped": &r.Stopped, "bindingsObserved": &r.BindingsObserved,
		"atomicSnapshot": &r.AtomicSnapshot, "identityIntegrationVerified": &r.IdentityIntegrationVerified,
		"deploymentAuthorized": &r.DeploymentAuthorized,
	}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok {
			return fail()
		}
		dst, ok := fields[key]
		if !ok {
			return fail()
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) || json.Unmarshal(v, dst) != nil {
			return fail()
		}
		delete(fields, key)
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || len(fields) != 0 {
		return fail()
	}
	if _, e := d.Token(); e != io.EOF || !r.Valid() {
		return fail()
	}
	return r, nil
}
