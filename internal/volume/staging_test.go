package volume

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReviewStagedCopy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("rootless")
	}
	ctx := context.Background()
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	stage := ".gc-copy-" + strings.Repeat("a", 32)
	if e := os.Mkdir(filepath.Join(p, stage), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(p, "published"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(p, stage, "data"), []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := os.OpenRoot(filepath.Join(p, stage))
	if e != nil {
		t.Fatal(e)
	}
	pin, e := copyPayload(ctx, r, nil)
	r.Close()
	if e != nil {
		t.Fatal(e)
	}
	census, e := ReviewStaging(ctx, p)
	if e != nil || !census.ReadOnly || !census.ReviewRequired || census.PublishedDirectories != 1 || census.InterruptedStagingDirectories != 1 || census.CleanupAuthorized || census.PublicationAuthorized {
		t.Fatal(census, e)
	}
	review, e := ReviewStaged(ctx, p, stage, pin.ContentSHA256)
	if e != nil || !review.ReadOnly || !review.ExpectedDigestMatches || !review.ReviewRequired || review.Files != 1 || review.Bytes != 9 || review.CleanupAuthorized || review.PublicationAuthorized {
		t.Fatal(review, e)
	}
	if _, e = ReviewStaged(ctx, p, stage, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong pin admitted")
	}
	if _, e = ReviewStaged(ctx, p, "../"+stage, pin.ContentSHA256); e == nil {
		t.Fatal("invalid name admitted")
	}
	if _, e = VerifyBackup(ctx, filepath.Join(p, stage), pin.ContentSHA256); e == nil {
		t.Fatal("stage admitted as ordinary backup")
	}
	if e = os.Symlink(stage, filepath.Join(p, ".gc-copy-"+strings.Repeat("b", 32))); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewStaging(ctx, p); e == nil {
		t.Fatal("symlinked stage admitted")
	}
}
func TestStagingReviewRespectsActiveWriter(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("rootless")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	lock, e := lockStore(context.Background(), r, syscall.LOCK_EX)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, e = ReviewStaging(ctx, p); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
}

func TestRecoverStagedWholeSet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("rootless")
	}
	ctx := context.Background()
	p, d := t.TempDir(), t.TempDir()
	for _, dir := range []string{p, d} {
		if e := os.Chmod(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	name := ".gc-copy-" + strings.Repeat("a", 32)
	stage := filepath.Join(p, name)
	if e := os.Mkdir(stage, 0700); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"database", "config"} {
		if e := os.Mkdir(filepath.Join(stage, id), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(stage, id, "data"), []byte(id), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r, e := os.OpenRoot(stage)
	if e != nil {
		t.Fatal(e)
	}
	f, e := copyPayload(ctx, r, nil)
	r.Close()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = RecoverStagedSet(ctx, p, name, "sha256:"+strings.Repeat("0", 64), d, "wrong"); e == nil {
		t.Fatal("wrong pin")
	}
	b, e := RecoverStagedSet(ctx, p, name, f.ContentSHA256, d, "recovered")
	if e != nil || !b.WholeStoreCopy || b.VolumeCount != 2 || !b.DigestMatches {
		t.Fatal(b, e)
	}
	if _, e = FingerprintSet(ctx, filepath.Join(d, "recovered"), f.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = ReviewStaged(ctx, p, name, f.ContentSHA256); e != nil {
		t.Fatal(e)
	}
}
