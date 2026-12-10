package nativeobservation

import (
	"encoding/json"
	"strings"
	"testing"
)

const validJSON = `{"scope":"native-receipt-bound-development-preview","readOnly":true,"expected":3,"running":2,"stopped":1,"bindingsObserved":true,"atomicSnapshot":false,"identityIntegrationVerified":false,"deploymentAuthorized":false}`

func TestDecodeExactReport(t *testing.T) {
	r, e := Decode([]byte(validJSON))
	if e != nil || r.Expected != 3 || r.Running != 2 || r.Stopped != 1 {
		t.Fatal(r, e)
	}
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	r2, e := Decode(b)
	if e != nil || r2 != r {
		t.Fatal(r2, e)
	}
}
func TestDecodeRefusesAmbiguousOrUnqualified(t *testing.T) {
	cases := []string{
		strings.Replace(validJSON, `"expected":3`, `"expected":3,"expected":3`, 1),
		strings.Replace(validJSON, `"expected":3`, `"EXPECTED":3`, 1),
		strings.Replace(validJSON, `"expected":3`, `"expected":null`, 1),
		strings.Replace(validJSON, `"expected":3`, `"expected":3.0`, 1),
		strings.Replace(validJSON, `"expected":3,`, "", 1),
		strings.Replace(validJSON, `"expected":3`, `"expected":4`, 1),
		strings.Replace(validJSON, `"running":2`, `"running":-1`, 1),
		strings.Replace(validJSON, `"stopped":1`, `"stopped":0`, 1),
		strings.Replace(validJSON, `"readOnly":true`, `"readOnly":false`, 1),
		strings.Replace(validJSON, `"bindingsObserved":true`, `"bindingsObserved":false`, 1),
		strings.Replace(validJSON, `"atomicSnapshot":false`, `"atomicSnapshot":true`, 1),
		strings.Replace(validJSON, `"identityIntegrationVerified":false`, `"identityIntegrationVerified":true`, 1),
		strings.Replace(validJSON, `"deploymentAuthorized":false`, `"deploymentAuthorized":true`, 1),
		strings.Replace(validJSON, `"scope":"native-receipt-bound-development-preview"`, `"scope":"host-wide"`, 1),
		strings.Replace(validJSON, `"expected":3`, `"expected":3,"receipt":"private"`, 1),
		validJSON + "{}", strings.Repeat(" ", MaxBytes+1), string([]byte{0xff}), "null", "[]",
	}
	for _, s := range cases {
		if r, e := Decode([]byte(s)); e != ErrUnavailable || r != (Report{}) {
			t.Fatal("invalid report accepted")
		}
	}
}
