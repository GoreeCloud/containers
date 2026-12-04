package volume

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVolumeSetRoundTrip(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	src, back, dest := t.TempDir(), t.TempDir(), t.TempDir()
	for _, p := range []string{src, back, dest} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, id := range []string{"db", "config"} {
		if _, e := Create(ctx, src, id); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(src, id, "data"), []byte("synthetic "+id), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pin, e := FingerprintSet(ctx, src, "")
	if e != nil || pin.VolumeCount != 2 || pin.Files != 2 || pin.DigestMatches || !pin.ReadOnly {
		t.Fatal(pin, e)
	}
	if _, e = CopySet(ctx, src, "sha256:"+strings.Repeat("0", 64), back, "set", false); e == nil {
		t.Fatal("wrong pin accepted")
	}
	if n, e := Count(ctx, back); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	b, e := CopySet(ctx, src, pin.ContentSHA256, back, "set", false)
	if e != nil || b.Restored || !b.WholeStoreCopy || !b.DigestMatches || b.VolumeCount != 2 || b.ApplicationConsistent || b.MountVerified {
		t.Fatal(b, e)
	}
	r, e := CopySet(ctx, b.Directory, pin.ContentSHA256, dest, "new", true)
	if e != nil || !r.Restored || r.ContentSHA256 != pin.ContentSHA256 {
		t.Fatal(r, e)
	}
	if _, e = FingerprintSet(ctx, r.Directory, pin.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if n, e := Count(ctx, r.Directory); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	if _, e = CopySet(ctx, b.Directory, pin.ContentSHA256, dest, "new", true); e == nil {
		t.Fatal("overwrite admitted")
	}
	if _, e = CopySet(ctx, src, pin.ContentSHA256, src, "new", false); e == nil {
		t.Fatal("alias admitted")
	}
	if e = os.WriteFile(filepath.Join(r.Directory, "db", "data"), []byte("different"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = FingerprintSet(ctx, r.Directory, pin.ContentSHA256); e == nil {
		t.Fatal("tampering accepted")
	}
	for _, p := range []string{src, b.Directory} {
		if _, e = FingerprintSet(ctx, p, pin.ContentSHA256); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Mkdir(filepath.Join(src, ".gc-copy-"+strings.Repeat("a", 32)), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = FingerprintSet(ctx, src, ""); e == nil {
		t.Fatal("unfinished set admitted")
	}
	if _, e = CopySet(ctx, src, pin.ContentSHA256, back, "other", false); e == nil {
		t.Fatal("unfinished set copied")
	}
}
func TestVolumeSetReservationAndEmptyRefusal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	src, back := t.TempDir(), t.TempDir()
	for _, p := range []string{src, back} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := FingerprintSet(ctx, src, ""); e == nil {
		t.Fatal("empty set admitted")
	}
	if _, e := Create(ctx, src, "data"); e != nil {
		t.Fatal(e)
	}
	p, e := FingerprintSet(ctx, src, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(src, attachmentMarker), []byte("uncertain"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = CopySet(ctx, src, p.ContentSHA256, back, "set", false); e == nil {
		t.Fatal("reserved source admitted")
	}
	if _, e = FingerprintSet(ctx, src, p.ContentSHA256); e == nil {
		t.Fatal("reserved source verified")
	}
}
