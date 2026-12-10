package ociimage

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestStageLayerGraph(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot private staging required")
	}
	ctx := context.Background()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	layers := func() []LayerInput {
		return []LayerInput{
			graphFixture(t,
				graphFixtureEntry{"lib/file", "old", "", tar.TypeReg},
				graphFixtureEntry{"bin/hard", "", "lib/file", tar.TypeLink},
				graphFixtureEntry{"bin/old-alias", "", "lib/file", tar.TypeLink},
				graphFixtureEntry{"bin/sym", "", "../lib/file", tar.TypeSymlink},
				graphFixtureEntry{"bin/hard-sym", "", "hard", tar.TypeSymlink},
				graphFixtureEntry{"cache/old", "gone", "", tar.TypeReg},
			),
			graphFixture(t,
				graphFixtureEntry{"lib/file", "newer", "", tar.TypeReg},
				graphFixtureEntry{"cache/new", "ok", "", tar.TypeReg},
				graphFixtureEntry{"cache/.wh..wh..opq", "", "", tar.TypeReg},
			),
		}
	}
	bad := layers()
	bad[1].DiffID = dockerArchiveFixturePin([]byte("wrong"))
	if r, err := StageLayerGraph(ctx, bad, parent); err == nil || r.Directory != "" || r.FinalTreeVerified {
		t.Fatal("bad source accepted")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("unverified source allocated destination")
	}
	r, err := StageLayerGraph(ctx, layers(), parent)
	if err != nil || !r.FinalTreeVerified || !r.Graph.DiffIDsVerified ||
		r.ExecutionAuthorized || r.Graph.ExecutionAuthorized || r.Graph.ExtractionAuthorized ||
		r.Graph.RegularPaths != 4 || r.Graph.UniqueFileIdentities != 3 || r.Graph.UniqueFileBytes != 10 {
		t.Fatalf("unexpected result: %+v %v", r, err)
	}
	for name, want := range map[string]string{
		"lib/file": "newer", "bin/sym": "newer", "bin/hard": "old",
		"bin/old-alias": "old", "bin/hard-sym": "old", "cache/new": "ok",
	} {
		got, err := os.ReadFile(filepath.Join(r.Directory, name))
		if err != nil || string(got) != want {
			t.Fatalf("unexpected content %s: %v", name, err)
		}
	}
	hard, err := os.Lstat(filepath.Join(r.Directory, "bin/hard"))
	if err != nil || hard.Mode().Perm() != 0600 || hard.Sys().(*syscall.Stat_t).Nlink != 2 {
		t.Fatal("hardlink count or mode incorrect")
	}
	alias, err := os.Lstat(filepath.Join(r.Directory, "bin/old-alias"))
	if err != nil || !os.SameFile(hard, alias) {
		t.Fatal("old inode aliases differ")
	}
	newFile, err := os.Lstat(filepath.Join(r.Directory, "lib/file"))
	if err != nil || os.SameFile(hard, newFile) {
		t.Fatal("replacement incorrectly shares original inode")
	}
	for name, want := range map[string]string{"bin/sym": "../lib/file", "bin/hard-sym": "hard"} {
		got, err := os.Readlink(filepath.Join(r.Directory, name))
		if err != nil || got != want {
			t.Fatal("symlink text changed")
		}
	}
	for _, name := range []string{"cache/old", "cache/.wh..wh..opq"} {
		if _, err := os.Lstat(filepath.Join(r.Directory, name)); !os.IsNotExist(err) {
			t.Fatal("obsolete or marker path exists")
		}
	}
}

func TestGraphCaptureBound(t *testing.T) {
	// A large declared member should be refused before reading its payload.
	// Only a header is needed to exercise the allocation boundary.
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "large", Typeflag: tar.TypeReg, Mode: 0600, Size: maxGraphCaptureBytes + 1, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	pin := dockerArchiveFixturePin(b.Bytes())
	l := LayerInput{Reader: bytes.NewReader(b.Bytes()), Media: MediaLayer, Digest: pin, DiffID: pin, Size: int64(b.Len())}
	called := false
	_, err := buildLayerGraph(context.Background(), []LayerInput{l}, true, func(map[string]graphNode) error {
		called = true
		return nil
	})
	if err == nil || err.Error() != "graph staging memory bound exceeded" || called {
		t.Fatalf("capture bound not enforced: %v", err)
	}
}
