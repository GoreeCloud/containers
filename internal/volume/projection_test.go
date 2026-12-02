package volume

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReservedExport(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	store, dest := t.TempDir(), t.TempDir()
	for _, p := range []string{store, dest} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := Create(ctx, store, "data"); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(store, "data", "payload")
	if e := os.WriteFile(source, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := Fingerprint(ctx, store, "data", "")
	if e != nil {
		t.Fatal(e)
	}
	id, plan := "gc-"+strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64)
	r, e := PrepareAttachment(ctx, store, "data", f.ContentSHA256, id, plan)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ExportAttachment(ctx, store, r.ReservationSHA256, "gc-"+strings.Repeat("c", 40), plan, dest, "copy"); e == nil {
		t.Fatal("foreign logical instance accepted")
	}
	if _, e = ExportAttachment(ctx, store, r.ReservationSHA256, id, plan, store, "copy"); e == nil {
		t.Fatal("same store accepted")
	}
	if e = os.WriteFile(source, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ExportAttachment(ctx, store, r.ReservationSHA256, id, plan, dest, "copy"); e == nil {
		t.Fatal("changed content published")
	}
	if _, e = os.Stat(filepath.Join(dest, "copy")); !os.IsNotExist(e) {
		t.Fatal("partial destination published")
	}
	if e = os.WriteFile(source, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	exported, e := ExportAttachment(ctx, store, r.ReservationSHA256, id, plan, dest, "copy")
	if e != nil || exported.ContentSHA256 != f.ContentSHA256 || exported.MountVerified || exported.ApplicationConsistent {
		t.Fatal(exported, e)
	}
	if _, e = VerifyBackup(ctx, exported.Directory, f.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = ExportAttachment(ctx, store, r.ReservationSHA256, id, plan, dest, "copy"); e == nil {
		t.Fatal("existing destination replaced")
	}
	if _, e = ReviewAttachment(ctx, store, r.ReservationSHA256, false); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(exported.Directory, "payload"), []byte("other"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(source); e != nil || string(b) != "synthetic" {
		t.Fatal("copy altered source", e)
	}
	if _, e = ReviewAttachment(ctx, store, r.ReservationSHA256, true); e != nil {
		t.Fatal(e)
	}
}
