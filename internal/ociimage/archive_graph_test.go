package ociimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageArchiveGraphDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot private staging required")
	}
	ctx := context.Background()
	base := graphFixture(t,
		graphFixtureEntry{"lib/file", "old", "", tar.TypeReg},
		graphFixtureEntry{"alias", "", "lib/file", tar.TypeLink},
		graphFixtureEntry{"alias2", "", "lib/file", tar.TypeLink},
		graphFixtureEntry{"sym", "", "lib/file", tar.TypeSymlink},
		graphFixtureEntry{"obsolete", "gone", "", tar.TypeReg})
	upper := graphFixture(t,
		graphFixtureEntry{"lib/file", "new", "", tar.TypeReg},
		graphFixtureEntry{".wh.obsolete", "", "", tar.TypeReg})
	read := func(l LayerInput) []byte {
		t.Helper()
		b, err := io.ReadAll(l.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rawLayers := [][]byte{read(base), read(upper)}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	config := encode(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{base.DiffID, upper.DiffID}}})
	cp := dockerArchiveFixturePin(config)
	for _, kind := range []string{"docker", "oci"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			var entries []dockerArchiveFixtureEntry
			var indexPin, manifestPin string
			if kind == "docker" {
				names := []string{strings.Repeat("a", 64) + "/layer.tar", strings.Repeat("b", 64) + "/layer.tar"}
				entries = []dockerArchiveFixtureEntry{{names[0], rawLayers[0]}, {names[1], rawLayers[1]}, {cp[7:] + ".json", config}, {"manifest.json", encode([]map[string]any{{"Config": cp[7:] + ".json", "RepoTags": []string{"fixture:latest"}, "Layers": names}})}}
			} else {
				put := func(media string, b []byte) ManifestDescriptor {
					d := ManifestDescriptor{media, dockerArchiveFixturePin(b), int64(len(b))}
					entries = append(entries, dockerArchiveFixtureEntry{"blobs/sha256/" + d.Digest[7:], b})
					return d
				}
				c := put(MediaConfig, config)
				var compressed bytes.Buffer
				z := gzip.NewWriter(&compressed)
				if _, err := z.Write(rawLayers[0]); err != nil {
					t.Fatal(err)
				}
				if err := z.Close(); err != nil {
					t.Fatal(err)
				}
				ds := []ManifestDescriptor{put(MediaLayerGzip, compressed.Bytes()), put(MediaLayer, rawLayers[1])}
				m := put(MediaManifest, encode(map[string]any{"schemaVersion": 2, "mediaType": MediaManifest, "config": c, "layers": ds}))
				index := encode(map[string]any{"schemaVersion": 2, "mediaType": MediaIndex, "manifests": []ManifestDescriptor{m}})
				indexPin, manifestPin = dockerArchiveFixturePin(index), m.Digest
				entries = append(entries, dockerArchiveFixtureEntry{"index.json", index}, dockerArchiveFixtureEntry{"oci-layout", []byte("{\"imageLayoutVersion\":\"1.0.0\"}")})
			}
			raw := dockerArchiveFixtureTar(t, entries)
			pin := dockerArchiveFixturePin(raw)
			stage := func(input io.ReaderAt, p string) (StagedArchiveGraph, error) {
				if kind == "docker" {
					return StageDockerArchiveGraphDisk(ctx, input, p, int64(len(raw)), cp, parent)
				}
				return StageOCIArchiveGraphDisk(ctx, input, p, int64(len(raw)), indexPin, manifestPin, "amd64", parent)
			}
			if kind == "docker" {
				if _, _, err := VerifyDockerSaveArchive(ctx, bytes.NewReader(raw), pin, int64(len(raw)), cp); err == nil {
					t.Fatal("strict legacy policy accepted links")
				}
			} else if _, _, err := VerifyOCIArchiveWithWhiteouts(ctx, bytes.NewReader(raw), pin, int64(len(raw)), indexPin, manifestPin, "amd64", true); err == nil {
				t.Fatal("strict OCI policy accepted links")
			}
			if r, err := stage(bytes.NewReader(raw), dockerArchiveFixturePin([]byte("bad"))); err == nil || r.Stage.FinalTreeVerified {
				t.Fatal("bad outer archive pin accepted")
			}
			if r, err := stage(&changedArchiveReader{data: raw}, pin); err == nil || r.Stage.FinalTreeVerified {
				t.Fatal("changed source accepted")
			}
			if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
				t.Fatal("invalid archive left a named output")
			}
			r, err := stage(bytes.NewReader(raw), pin)
			if err != nil || !r.Archive.DiffIDsVerified || !r.Stage.FinalTreeVerified || !r.Stage.DiskBacked ||
				r.Archive.ConfigDigest != cp || r.Archive.WhiteoutMarkersVerified != 1 ||
				r.Archive.ExecutionAuthorized || r.Stage.ExecutionAuthorized || r.Archive.SourceProvenanceVerified {
				t.Fatalf("unexpected stage: %+v %v", r, err)
			}
			for name, want := range map[string]string{"lib/file": "new", "alias": "old", "alias2": "old", "sym": "new"} {
				b, err := os.ReadFile(filepath.Join(r.Stage.Directory, name))
				if err != nil || string(b) != want {
					t.Fatal("staged payload mismatch")
				}
			}
			a, err := os.Lstat(filepath.Join(r.Stage.Directory, "alias"))
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.Lstat(filepath.Join(r.Stage.Directory, "alias2"))
			if err != nil || !os.SameFile(a, b) {
				t.Fatal("hardlink identity mismatch")
			}
			for _, n := range []string{"obsolete", ".wh.obsolete"} {
				if _, err := os.Lstat(filepath.Join(r.Stage.Directory, n)); !os.IsNotExist(err) {
					t.Fatal("whiteout result incorrect")
				}
			}
			if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(r.Stage.Directory) {
				t.Fatal("unexpected intermediate layout or spool")
			}
		})
	}
}
