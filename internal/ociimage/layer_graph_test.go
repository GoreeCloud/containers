package ociimage

import (
	"archive/tar"
	"bytes"
	"context"
	"testing"
)

type graphFixtureEntry struct {
	name, body, target string
	kind               byte
}

func graphFixture(t *testing.T, entries ...graphFixtureEntry) LayerInput {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Linkname: e.target, Typeflag: e.kind, Mode: 0600, Size: int64(len(e.body)), Format: tar.FormatUSTAR}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pin := dockerArchiveFixturePin(b.Bytes())
	return LayerInput{Reader: bytes.NewReader(b.Bytes()), Media: MediaLayer, Digest: pin, DiffID: pin, Size: int64(b.Len())}
}

func TestVerifyLayerGraph(t *testing.T) {
	ctx := context.Background()
	lower := func() LayerInput {
		return graphFixture(t,
			graphFixtureEntry{"lib/file", "old", "", tar.TypeReg},
			graphFixtureEntry{"bin/hard", "", "lib/file", tar.TypeLink},
			graphFixtureEntry{"bin/sym", "", "../lib/file", tar.TypeSymlink},
			graphFixtureEntry{"cache/old", "gone", "", tar.TypeReg},
			graphFixtureEntry{"keep", "x", "", tar.TypeReg},
		)
	}
	upper := func() LayerInput {
		return graphFixture(t,
			graphFixtureEntry{"lib/file", "newer", "", tar.TypeReg},
			graphFixtureEntry{"cache/new", "ok", "", tar.TypeReg},
			graphFixtureEntry{"cache/.wh..wh..opq", "", "", tar.TypeReg},
			graphFixtureEntry{"keep-alias", "", "keep", tar.TypeLink},
		)
	}
	r, err := VerifyLayerGraph(ctx, []LayerInput{lower(), upper()})
	if err != nil || !r.ReadOnly || !r.DiffIDsVerified || !r.DescriptorPinsVerified ||
		r.ExtractionAuthorized || r.ExecutionAuthorized || r.SourceProvenanceVerified ||
		r.Layers != 2 || r.Directories != 3 || r.RegularPaths != 5 || r.SymbolicLinks != 1 ||
		r.UniqueFileIdentities != 4 || r.SharedFilePaths != 1 || r.LogicalFileBytes != 12 ||
		r.UniqueFileBytes != 11 || r.WhiteoutMarkers != 1 || r.RemovedPaths != 1 || r.ReplacedPaths != 1 {
		t.Fatalf("unexpected graph: %+v %v", r, err)
	}
	r, err = VerifyLayerGraph(ctx, []LayerInput{lower(), upper(), graphFixture(t,
		graphFixtureEntry{"lib/.wh.file", "", "", tar.TypeReg},
		graphFixtureEntry{"bin/.wh.sym", "", "", tar.TypeReg},
	)})
	if err != nil || r.RegularPaths != 4 || r.SymbolicLinks != 0 || r.UniqueFileIdentities != 3 ||
		r.LogicalFileBytes != 7 || r.UniqueFileBytes != 6 || r.RemovedPaths != 3 {
		t.Fatalf("hardlink lifetime was not preserved: %+v %v", r, err)
	}
	for _, tc := range []struct {
		name  string
		entry graphFixtureEntry
	}{
		{"dangling after deletion", graphFixtureEntry{"lib/.wh.file", "", "", tar.TypeReg}},
		{"symlink ancestor", graphFixtureEntry{"bin/sym/child", "x", "", tar.TypeReg}},
		{"hardlink ancestor", graphFixtureEntry{"bin/hard/child", "x", "", tar.TypeReg}},
		{"opaque non-directory", graphFixtureEntry{"lib/file/.wh..wh..opq", "", "", tar.TypeReg}},
		{"link chain", graphFixtureEntry{"chain", "", "bin/sym", tar.TypeSymlink}},
		{"hardlink to alias", graphFixtureEntry{"chain", "", "bin/hard", tar.TypeLink}},
		{"missing target", graphFixtureEntry{"bad", "", "missing", tar.TypeLink}},
		{"type collision", graphFixtureEntry{"lib", "x", "", tar.TypeReg}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r, err := VerifyLayerGraph(ctx, []LayerInput{lower(), graphFixture(t, tc.entry)}); err == nil || r.ReadOnly || r.DiffIDsVerified {
				t.Fatal("unsafe graph accepted or partial report published")
			}
		})
	}
	if _, err := VerifyLayerGraph(ctx, []LayerInput{lower(), graphFixture(t,
		graphFixtureEntry{"lib/file", "new", "", tar.TypeReg},
		graphFixtureEntry{"ambiguous", "", "lib/file", tar.TypeLink},
	)}); err == nil {
		t.Fatal("ambiguous hardlink replacement accepted")
	}
	bad := upper()
	bad.DiffID = dockerArchiveFixturePin([]byte("wrong"))
	if _, err := VerifyLayerGraph(ctx, []LayerInput{lower(), bad}); err == nil {
		t.Fatal("incorrect DiffID accepted")
	}
}
