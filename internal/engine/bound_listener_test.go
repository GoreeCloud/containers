package engine

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestParseLoopbackListener(t *testing.T) {
	h := "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	row := "0: 0100007F:3C48 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1234\n"
	for _, c := range []struct {
		raw  string
		want uint64
		bad  bool
	}{
		{h, 0, false}, {h + row, 1234, false}, {h + strings.Replace(row, "3C48", "3C49", 1), 0, false},
		{h + strings.Replace(row, " 0A ", " 01 ", 1), 0, false}, {h + row + row, 0, true},
		{h + strings.Replace(row, "0100007F", "00000000", 1), 0, true},
		{h + strings.Replace(row, "1234", "0", 1), 0, true}, {h + "bad", 0, true},
	} {
		got, e := parseLoopbackListener(c.raw, 15432)
		if got != c.want || (e != nil) != c.bad {
			t.Fatalf("got %v %v want %v bad=%v", got, e, c.want, c.bad)
		}
	}
}

// Opt-in, read-only test of the exact synthetic delegated-guest fixture.
func TestActualBoundListenerFixture(t *testing.T) {
	w := os.Getenv("GC_LISTENER_FIXTURE")
	if w == "" {
		t.Skip("explicit synthetic fixture required")
	}
	if os.Geteuid() == 0 || filepath.Dir(w) != "/tmp" || !regexp.MustCompile("^gcontainers-smoke[.][A-Za-z0-9]+$").MatchString(filepath.Base(w)) {
		t.Fatal("invalid fixture")
	}
	if e := privateDir(w); e != nil {
		t.Fatal(e)
	}
	dir := os.Getenv("GC_LISTENER_BUNDLE")
	if filepath.Dir(dir) != filepath.Join(w, "snapshots") || filepath.Clean(dir) != dir {
		t.Fatal("private synthetic snapshot required")
	}
	if e := privateDir(dir); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(w, "runtime", "goreecloud-containers")
	if e := privateDir(root); e != nil {
		t.Fatal(e)
	}
	rt, e := New("/usr/local/bin/runc", root, nil)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, e := rt.CaptureBinding(ctx, "delegated-probe", dir)
	if e != nil {
		t.Fatal(e)
	}
	yes, e := rt.ObserveBoundListener(ctx, b, 15432)
	if e != nil || !yes {
		t.Fatal("listener not verified", e)
	}
	no, e := rt.ObserveBoundListener(ctx, b, 15433)
	if e != nil || no {
		t.Fatal("absent listener not distinguished", e)
	}
	b.ProcessSHA256 = "sha256:" + strings.Repeat("0", 64)
	if _, e = rt.ObserveBoundListener(ctx, b, 15432); e == nil {
		t.Fatal("stale process generation admitted")
	}
}
