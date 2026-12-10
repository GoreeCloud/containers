package ociimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLayerLinks(t *testing.T) {
	type entry struct {
		name, target string
		kind         byte
	}
	fixture := func(entries ...entry) []byte {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, e := range entries {
			h := &tar.Header{Name: e.name, Linkname: e.target, Typeflag: e.kind, Mode: 0755, Format: tar.FormatUSTAR}
			if e.kind == tar.TypeReg {
				h.Size = 5
			}
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if h.Size != 0 {
				if _, err := w.Write([]byte("inert")); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	ctx := context.Background()
	file := entry{"lib/file", "", tar.TypeReg}
	valid := []entry{
		{"bin/sym", "../lib/file", tar.TypeSymlink},
		{"bin/hard", "lib/file", tar.TypeLink},
		file,
		{"bin/hard2", "lib/file", tar.TypeLink},
	}
	raw := fixture(valid...)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	if _, err := z.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	diff := dockerArchiveFixturePin(raw)
	for _, tc := range []struct {
		b     []byte
		media string
	}{{raw, MediaLayer}, {compressed.Bytes(), MediaLayerGzip}} {
		pin := dockerArchiveFixturePin(tc.b)
		r, err := VerifyLayerWithLinks(ctx, bytes.NewReader(tc.b), tc.media, pin, int64(len(tc.b)), diff)
		if err != nil || !r.DiffIDVerified || !r.DigestMatches || !r.DescriptorSizeVerified ||
			r.ExtractionAuthorized || r.Layer.SymlinkCount != 1 || r.Layer.HardlinkCount != 2 {
			t.Fatalf("unexpected link report: %+v %v", r, err)
		}
		if _, err := VerifyLayerWithLinks(ctx, bytes.NewReader(tc.b), tc.media, pin, int64(len(tc.b)), dockerArchiveFixturePin([]byte("wrong"))); err == nil {
			t.Fatal("wrong DiffID accepted")
		}
	}
	if _, err := InspectLayer(ctx, bytes.NewReader(raw), MediaLayer); err == nil {
		t.Fatal("default policy accepted links")
	}
	for _, tc := range []struct {
		name    string
		entries []entry
	}{
		{"absolute", []entry{file, {"bad", "/lib/file", tar.TypeSymlink}}},
		{"escape", []entry{file, {"bad", "../lib/file", tar.TypeSymlink}}},
		{"middle traversal", []entry{file, {"bad", "lib/../lib/file", tar.TypeSymlink}}},
		{"missing target", []entry{file, {"bad", "missing", tar.TypeSymlink}}},
		{"self", []entry{{"bad", "bad", tar.TypeSymlink}}},
		{"cycle", []entry{{"a", "b", tar.TypeSymlink}, {"b", "a", tar.TypeSymlink"}}},
		{"chain", []entry{file, {"a", "lib/file", tar.TypeSymlink}, {"b", "a", tar.TypeLink}}},
		{"directory", []entry{file, {"a", "lib", tar.TypeSymlink}}},
		{"ancestor first", []entry{file, {"a", "lib/file", tar.TypeSymlink}, {"a/b", "", tar.TypeReg}}},
		{"ancestor last", []entry{file, {"a/b", "", tar.TypeReg}, {"a", "lib/file", tar.TypeSymlink}}},
		{"hardlink traversal", []entry{file, {"a", "../lib/file", tar.TypeLink}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(tc.entries...)
			p := dockerArchiveFixturePin(b)
			if _, err := VerifyLayerWithLinks(ctx, bytes.NewReader(b), MediaLayer, p, int64(len(b)), p); err == nil {
				t.Fatal("unsafe link graph accepted")
			}
		})
	}
	if os.Geteuid() == 0 {
		t.Skip("nonroot staging required")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	input := LayerInput{Reader: bytes.NewReader(raw), Media: MediaLayer, Digest: diff, DiffID: diff, Size: int64(len(raw))}
	staged, err := StageLayerWithLinks(ctx, input, parent)
	if err != nil || staged.ExecutionAuthorized || staged.Layer.SymlinkCount != 1 || staged.Layer.HardlinkCount != 2 {
		t.Fatalf("staging failed: %+v %v", staged, err)
	}
	target, err := os.Lstat(filepath.Join(staged.Directory, "lib/file"))
	if err != nil || target.Mode().Perm() != 0600 || target.Sys().(*syscall.Stat_t).Nlink != 3 {
		t.Fatal("unexpected staged target mode or link count")
	}
	for _, name := range []string{"bin/hard", "bin/hard2"} {
		info, err := os.Lstat(filepath.Join(staged.Directory, name))
		if err != nil || !os.SameFile(target, info) {
			t.Fatal("hard link identity mismatch")
		}
	}
	sym := filepath.Join(staged.Directory, "bin/sym")
	if link, err := os.Readlink(sym); err != nil || link != "../lib/file" {
		t.Fatal("symlink text mismatch")
	}
	if b, err := os.ReadFile(sym); err != nil || string(b) != "inert" {
		t.Fatal("symlink content mismatch")
	}
	input.Reader = bytes.NewReader(raw)
	input.DiffID = dockerArchiveFixturePin([]byte("wrong"))
	if _, err := StageLayerWithLinks(ctx, input, parent); err == nil {
		t.Fatal("wrong DiffID staged")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 1 {
		t.Fatal("failed layer left an unexpected stage")
	}
}
