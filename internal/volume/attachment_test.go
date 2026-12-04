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

func TestAttachmentChangedIdentityAndIncompleteMarker(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	store := t.TempDir()
	if e := os.Chmod(store, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := Create(ctx, store, "source"); e != nil {
		t.Fatal(e)
	}
	v, e := Fingerprint(ctx, store, "source", "")
	if e != nil {
		t.Fatal(e)
	}
	instance, plan := "gc-"+strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64)
	p, e := PrepareAttachment(ctx, store, "source", v.ContentSHA256, instance, plan)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(store, "source"), filepath.Join(store, "original")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(store, "source"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewAttachment(ctx, store, p.ReservationSHA256, true); e == nil {
		t.Fatal("replacement inode accepted")
	}
	if _, e = os.Stat(filepath.Join(store, attachmentMarker)); e != nil {
		t.Fatal("reservation lost", e)
	}
	// Deliberately simulate a truncated durable marker in this private test.
	if e = os.WriteFile(filepath.Join(store, attachmentMarker), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewAttachment(ctx, store, attachmentDigest([]byte("{")), true); e == nil {
		t.Fatal("incomplete marker cancelled")
	}
	if _, e = PrepareAttachment(ctx, store, "source", v.ContentSHA256, instance, plan); e == nil {
		t.Fatal("incomplete marker replaced")
	}
	if _, e = Fingerprint(ctx, store, "source", ""); e == nil {
		t.Fatal("incomplete marker ignored")
	}
}

func TestAttachmentStoreAnchorRejectsPathReplacement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	parent := t.TempDir()
	store := filepath.Join(parent, "store")
	if e := os.Mkdir(store, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := open(store)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if e = checkAttachmentStore(r, store); e != nil {
		t.Fatal(e)
	}
	moved := filepath.Join(parent, "moved")
	if e = os.Rename(store, moved); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(store, 0700); e != nil {
		t.Fatal(e)
	}
	if e = checkAttachmentStore(r, store); e == nil {
		t.Fatal("replacement accepted")
	}
	if e = os.Remove(store); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(moved, store); e != nil {
		t.Fatal(e)
	}
	if e = checkAttachmentStore(r, store); e == nil {
		t.Fatal("symlink alias accepted")
	}
}
