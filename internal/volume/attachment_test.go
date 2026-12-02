package volume

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttachmentReservationBlocksCooperatingStoreOperations(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	store, backups := t.TempDir(), t.TempDir()
	for _, p := range []string{store, backups} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := Create(ctx, store, "source"); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(store, "source", "data")
	if e := os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	v, e := Fingerprint(ctx, store, "source", "")
	if e != nil {
		t.Fatal(e)
	}
	p, e := PrepareAttachment(ctx, store, "source", v.ContentSHA256, "gc-"+strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64))
	if e != nil || !p.ReservationPresent || !p.ContentVerified || p.MountAuthorized || p.Mounted || p.RuntimeBindingVerified {
		t.Fatal(p, e)
	}
	if _, e = Count(ctx, store); e == nil {
		t.Fatal("count accepted reservation")
	}
	if _, e = Create(ctx, store, "other"); e == nil {
		t.Fatal("create accepted reservation")
	}
	if _, e = Fingerprint(ctx, store, "source", ""); e == nil {
		t.Fatal("fingerprint accepted reservation")
	}
	if _, e = Backup(ctx, store, "source", backups); e == nil {
		t.Fatal("backup accepted reservation")
	}
	if _, e = ReviewAttachment(ctx, store, "sha256:"+strings.Repeat("0", 64), true); e == nil {
		t.Fatal("wrong pin cancelled")
	}
	r, e := ReviewAttachment(ctx, store, p.ReservationSHA256, false)
	if e != nil || !r.ReadOnly || !r.ReservationPresent || !r.ContentVerified || r.Cancelled {
		t.Fatal(r, e)
	}
	if e = os.WriteFile(path, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewAttachment(ctx, store, p.ReservationSHA256, true); e == nil {
		t.Fatal("changed payload cancelled")
	}
	if e = os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e = ReviewAttachment(ctx, store, p.ReservationSHA256, true)
	if e != nil || !r.Cancelled || r.ReservationPresent || r.MountAuthorized {
		t.Fatal(r, e)
	}
	if _, e = Fingerprint(ctx, store, "source", v.ContentSHA256); e != nil {
		t.Fatal(e)
	}
}
