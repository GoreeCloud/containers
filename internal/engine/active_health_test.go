package engine

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestActiveHealthInvalidInputs(t *testing.T) {
	p := HealthRequest{Port: 15432, Path: "/ready", BodySHA256: "sha256:" + strings.Repeat("a", 64), TimeoutMS: 1000, HelperSHA256: "sha256:" + strings.Repeat("b", 64)}
	if _, e := p.expectation(); e != nil {
		t.Fatal(e)
	}
	for _, q := range []HealthRequest{{}, {Port: 80, Path: p.Path, BodySHA256: p.BodySHA256, TimeoutMS: p.TimeoutMS, HelperSHA256: p.HelperSHA256}, {Port: p.Port, Path: "/a//b", BodySHA256: p.BodySHA256, TimeoutMS: p.TimeoutMS, HelperSHA256: p.HelperSHA256}, {Port: p.Port, Path: p.Path, BodySHA256: p.BodySHA256, TimeoutMS: 6000, HelperSHA256: p.HelperSHA256}} {
		if _, e := q.expectation(); e == nil {
			t.Fatal("invalid health input admitted")
		}
	}
	for _, raw := range []string{"{}", "{", "null", "{} {}"} {
		var out bytes.Buffer
		if e := RunActiveHealthChild(strings.NewReader(raw), &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid child input admitted")
		}
	}
	e := &Engine{}
	if _, err := e.ProbeBoundHTTP(context.Background(), InstanceBinding{ID: "test"}, p); err == nil {
		t.Fatal("unreviewed engine admitted")
	}
}
