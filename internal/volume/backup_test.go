package volume

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	store := t.TempDir()
	backups := t.TempDir()
	os.Chmod(store, 0700)
	os.Chmod(backups, 0700)
	if _, e := Create(ctx, store, "source"); e != nil {
		t.Fatal(e)
	}
	src := filepath.Join(store, "source")
	if e := os.Mkdir(filepath.Join(src, "nested"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(src, "nested", "data"), []byte("family fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(src, "empty"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Backup(ctx, store, "source", backups)
	if e != nil || r.Files != 2 || r.Bytes != 14 || r.ApplicationConsistent {
		t.Fatal(r, e)
	}
	rr, e := Restore(ctx, store, "restored", r.Directory, r.ContentSHA256)
	if e != nil || !rr.Restored || rr.ContentSHA256 != r.ContentSHA256 {
		t.Fatal(rr, e)
	}
	b, e := os.ReadFile(filepath.Join(store, "restored", "nested", "data"))
	if e != nil || string(b) != "family fixture" {
		t.Fatal(string(b), e)
	}
	if _, e = Restore(ctx, store, "source", r.Directory, r.ContentSHA256); e == nil {
		t.Fatal("overwrite allowed")
	}
	if _, e = Restore(ctx, store, "bad", r.Directory, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong pin accepted")
	}
	if _, e = os.Stat(filepath.Join(store, "bad")); !os.IsNotExist(e) {
		t.Fatal("failed restore retained new tree")
	}
	if e = os.Symlink("empty", filepath.Join(src, "link")); e != nil {
		t.Fatal(e)
	}
	if _, e = Backup(ctx, store, "source", backups); e == nil {
		t.Fatal("link accepted")
	}
	entries, e := os.ReadDir(backups)
	if e != nil || len(entries) != 1 {
		t.Fatal("failed backup retained partial tree", e)
	}
}

func TestCopyReadbackRejectsChangedSourceOrDestination(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	for _, changed := range []string{"source", "destination"} {
		t.Run(changed, func(t *testing.T) {
			ctx := context.Background()
			srcPath, dstPath := t.TempDir(), t.TempDir()
			for _, p := range []string{srcPath, dstPath} {
				if e := os.Chmod(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			src, e := os.OpenRoot(srcPath)
			if e != nil {
				t.Fatal(e)
			}
			defer src.Close()
			dst, e := os.OpenRoot(dstPath)
			if e != nil {
				t.Fatal(e)
			}
			defer dst.Close()
			if e := os.WriteFile(filepath.Join(srcPath, "data"), []byte("original"), 0600); e != nil {
				t.Fatal(e)
			}
			r, e := copyPayload(ctx, src, dst)
			if e != nil {
				t.Fatal(e)
			}
			if e = verifyCopyReadback(ctx, src, dst, r); e != nil {
				t.Fatal(e)
			}
			path := srcPath
			if changed == "destination" {
				path = dstPath
			}
			if e = os.WriteFile(filepath.Join(path, "data"), []byte("modified"), 0600); e != nil {
				t.Fatal(e)
			}
			if e = verifyCopyReadback(ctx, src, dst, r); e == nil {
				t.Fatal("modified payload accepted")
			}
		})
	}
}

func TestPublishCopyRefusesChangedSourceIdentity(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	ctx := context.Background()
	srcPath, dstPath := t.TempDir(), t.TempDir()
	for _, p := range []string{srcPath, dstPath} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	src, e := os.OpenRoot(srcPath)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	dst, e := os.OpenRoot(dstPath)
	if e != nil {
		t.Fatal(e)
	}
	defer dst.Close()
	if e = os.WriteFile(filepath.Join(srcPath, "data"), []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	calls := 0
	_, e = publishCopy(ctx, src, dst, dstPath, "new", "", false, func() error {
		calls++
		if calls == 2 {
			return os.ErrNotExist
		}
		return nil
	})
	if e == nil || calls != 2 {
		t.Fatal("changed source accepted", e, calls)
	}
	if _, e = os.Lstat(filepath.Join(dstPath, "new")); !os.IsNotExist(e) {
		t.Fatal("failed copy retained tree", e)
	}
}

func TestVolumeDepthBound(t *testing.T) {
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
	path := filepath.Join(store, "source")
	for i := 0; i < maxBackupDepth; i++ {
		path = filepath.Join(path, "d")
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := Fingerprint(ctx, store, "source", ""); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(path, "d"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := Fingerprint(ctx, store, "source", ""); e == nil {
		t.Fatal("overdepth fingerprint accepted")
	}
	if _, e := Backup(ctx, store, "source", backups); e == nil {
		t.Fatal("overdepth backup accepted")
	}
	entries, e := os.ReadDir(backups)
	if e != nil || len(entries) != 0 {
		t.Fatal("partial backup retained", e)
	}
}

type cancelAfterRead struct{ cancel context.CancelFunc }

func (r cancelAfterRead) Read(p []byte) (int, error) { p[0] = 1; r.cancel(); return 1, nil }
func TestPayloadReaderStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, e := io.CopyN(io.Discard, cancellablePayloadReader{ctx, cancelAfterRead{cancel}}, 2)
	if n != 1 || !errors.Is(e, context.Canceled) {
		t.Fatal(n, e)
	}
}
