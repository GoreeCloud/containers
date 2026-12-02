package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBoundConfinementIdentityEvidence(t *testing.T) {
	valid := "Uid: 100000 100000 100000 100000\nGid: 200000 200000 200000 200000\nNSpid: 123 1\nCapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\nSeccomp: 2\n"
	got, e := delegatedIDs(valid)
	if e != nil || got.UID != 100000 || got.GID != 200000 {
		t.Fatal(got, e)
	}
	raw, e := json.Marshal(got)
	if e != nil || string(raw) != "{}" {
		t.Fatal("private IDs exposed", e)
	}
	for _, bad := range []string{
		strings.ReplaceAll(valid, "100000", "1000"),
		strings.Replace(valid, "200000", "4294967295", 1),
		strings.Replace(valid, "100000 100000", "100000 100001", 1),
		strings.Replace(valid, "NoNewPrivs: 1", "NoNewPrivs: 0", 1),
		strings.Replace(valid, "CapAmb: 0000000000000000", "CapAmb: 0000000000000001", 1),
		valid + "Gid: 200000 200000 200000 200000\n",
	} {
		if _, e = delegatedIDs(bad); e == nil {
			t.Fatal("invalid evidence accepted")
		}
	}
}
