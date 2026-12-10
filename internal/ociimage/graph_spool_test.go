package ociimage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type repeatingGraphReader struct{ b byte }

func (r repeatingGraphReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestStageLayerGraphDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot private staging required")
	}
	ctx := context.Background()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	const length int64 = 36 << 20
	source, err := os.CreateTemp(t.TempDir(), "layer-")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	hash := sha256.New()
	payloadHash := sha256.New()
	w := tar.NewWriter(io.MultiWriter(source, hash))
	if err := w.WriteHeader(&tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 0600, Size: length, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.MultiWriter(w, payloadHash), repeatingGraphReader{'x'}, length); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alias", "alias2"} {
		if err := w.WriteHeader(&tar.Header{Name: name, Linkname: "file", Typeflag: tar.TypeLink, Mode: 0600, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := source.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("sha256:%x", hash.Sum(nil))
	layers := func() []LayerInput {
		return []LayerInput{
			{Reader: io.NewSectionReader(source, 0, info.Size()), Media: MediaLayer, Size: info.Size(), Digest: pin, DiffID: pin},
			graphFixture(t, graphFixtureEntry{"file", "replacement", "", tar.TypeReg}),
		}
	}
	if _, err := StageLayerGraph(ctx, layers(), parent); err == nil || err.Error() != "graph staging memory bound exceeded" {
		t.Fatalf("memory bound was not retained: %v", err)
	}
	bad := layers()
	bad[1].DiffID = dockerArchiveFixturePin([]byte("wrong"))
	if r, err := StageLayerGraphDisk(ctx, bad, parent); err == nil || r.Directory != "" {
		t.Fatal("incorrect pin accepted")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("failed verification left a named spool or stage")
	}
	r, err := StageLayerGraphDisk(ctx, layers(), parent)
	if err != nil || !r.FinalTreeVerified || !r.DiskBacked || r.ExecutionAuthorized ||
		r.DiskPayloadLimitBytes < length+11 || r.SpoolPayloadBytes != length+11 ||
		r.Graph.UniqueFileIdentities != 2 || r.Graph.SharedFilePaths != 1 ||
		r.Graph.UniqueFileBytes != length+11 || r.Graph.LogicalFileBytes != 2*length+11 {
		t.Fatalf("unexpected staged graph: %+v %v", r, err)
	}
	for _, name := range []string{"alias", "alias2"} {
		f, err := os.Open(filepath.Join(r.Directory, name))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil || n != length || !bytes.Equal(h.Sum(nil), payloadHash.Sum(nil)) {
			t.Fatal("retained hardlink payload changed")
		}
	}
	first, err := os.Stat(filepath.Join(r.Directory, "alias"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(filepath.Join(r.Directory, "alias2"))
	if err != nil || !os.SameFile(first, second) || first.Sys().(*syscall.Stat_t).Nlink != 2 {
		t.Fatal("hardlink identity not preserved")
	}
	if data, err := os.ReadFile(filepath.Join(r.Directory, "file")); err != nil || string(data) != "replacement" {
		t.Fatal("replacement payload mismatch")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(r.Directory) {
		t.Fatal("unexpected named spool after success")
	}
}

func TestGraphSpoolAnonymousAndBounded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot private staging required")
	}
	parent := t.TempDir()
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spool, err := openGraphSpool(root)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.file.Close()
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("spool must be unlinked before payload capture")
	}
	p, err := spool.capture(3, bytes.NewReader([]byte("abc")))
	if err != nil || p.offset != 0 || p.digest != sha256.Sum256([]byte("abc")) {
		t.Fatal("invalid captured payload")
	}
	if _, err := spool.capture(MaxLayerUnpackedBytes, bytes.NewReader(nil)); err == nil || err.Error() != "graph spool payload bound exceeded" {
		t.Fatalf("spool cumulative bound not enforced: %v", err)
	}
	if err := spool.file.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("spool left a named artifact")
	}
}

func TestGraphAdaptiveCapacity(t *testing.T) {
	for _, tc := range []struct {
		blocks uint64
		block  int64
		want   int64
		fail   bool
	}{
		{0, 4096, 0, true},
		{uint64(graphDiskReserve / 4096), 4096, 0, true},
		{uint64((graphDiskReserve + 64<<20) / 4096), 4096, 32 << 20, false},
		{uint64((graphDiskReserve + 2*MaxLayerUnpackedBytes) / 4096), 4096, MaxLayerUnpackedBytes, false},
		{^uint64(0), 4096, MaxLayerUnpackedBytes, false},
		{^uint64(0), 1 << 62, MaxLayerUnpackedBytes, false},
		{1, 0, 0, true},
	} {
		got, err := graphCapacity(tc.blocks, tc.block)
		if got != tc.want || (err != nil) != tc.fail {
			t.Fatalf("capacity(%d,%d)=%d,%v; want %d fail=%v", tc.blocks, tc.block, got, err, tc.want, tc.fail)
		}
	}
	// Check the reduced ceiling before any file operation or reader use.
	s := graphSpool{used: 8, limit: 10}
	if _, err := s.capture(3, bytes.NewReader(nil)); err == nil || err.Error() != "adaptive graph spool capacity exceeded" {
		t.Fatalf("adaptive ceiling not enforced: %v", err)
	}
}
