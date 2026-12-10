package ociimage

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOCIArchiveWhiteouts(t *testing.T) {
	ctx := context.Background()
	lower := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{
		{"etc/old", []byte("obsolete")},
		{"etc/cache/old", []byte("obsolete")},
		{"etc/keep", []byte("preserved")},
	})
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	fixture := func(upper []byte) ([]byte, string, string) {
		t.Helper()
		entries := []dockerArchiveFixtureEntry{{"oci-layout", []byte("{\"imageLayoutVersion\":\"1.0.0\"}")}}
		put := func(media string, raw []byte) ManifestDescriptor {
			d := ManifestDescriptor{media, dockerArchiveFixturePin(raw), int64(len(raw))}
			entries = append(entries, dockerArchiveFixtureEntry{"blobs/sha256/" + d.Digest[7:], raw})
			return d
		}
		layers := []ManifestDescriptor{put(MediaLayer, lower), put(MediaLayer, upper)}
		c := put(MediaConfig, encode(map[string]any{
			"os": "linux", "architecture": "amd64",
			"rootfs": map[string]any{"type": "layers", "diff_ids": []string{layers[0].Digest, layers[1].Digest}},
		}))
		m := put(MediaManifest, encode(map[string]any{"schemaVersion": 2, "mediaType": MediaManifest, "config": c, "layers": layers}))
		index := encode(map[string]any{"schemaVersion": 2, "mediaType": MediaIndex, "manifests": []ManifestDescriptor{m}})
		entries = append(entries, dockerArchiveFixtureEntry{"index.json", index})
		return dockerArchiveFixtureTar(t, entries), dockerArchiveFixturePin(index), m.Digest
	}
	upper := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{
		{"etc/cache/new", []byte("new")},
		{"etc/cache/.wh..wh..opq", nil},
		{"etc/.wh.old", nil},
		{"etc/new", []byte("new")},
	})
	raw, index, manifest := fixture(upper)
	verify := func(raw []byte, index, manifest string, enabled bool) (DockerArchiveReport, error) {
		_, r, err := VerifyOCIArchiveWithWhiteouts(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), index, manifest, "amd64", enabled)
		return r, err
	}
	if _, err := verify(raw, index, manifest, false); err == nil {
		t.Fatal("default policy accepted whiteouts")
	}
	r, err := verify(raw, index, manifest, true)
	if err != nil || !r.DiffIDsVerified || !r.WhiteoutPolicyEnabled ||
		r.WhiteoutMarkersVerified != 2 || r.ExecutionAuthorized {
		t.Fatalf("invalid whiteout verification: %+v %v", r, err)
	}
	for _, member := range []dockerArchiveFixtureEntry{
		{"etc/.wh.", nil},
		{"etc/.wh..", nil},
		{"etc/.wh..wh.bad", nil},
		{"etc/.wh.old", []byte("invalid payload")},
		{"etc/.wh.old/child", nil},
	} {
		bad, i, m := fixture(dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{member}))
		if _, err := verify(bad, i, m, true); err == nil {
			t.Fatal("malformed whiteout accepted")
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("nonroot layout and store required")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	layout, err := MaterializeOCIArchiveLayoutWithWhiteouts(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), index, manifest, "amd64", parent, true)
	if err != nil || !layout.WhiteoutPolicyEnabled || layout.WhiteoutMarkersVerified != 2 || layout.VerifiedBlobs != 4 || layout.ExecutionAuthorized {
		t.Fatalf("invalid materialized layout: %+v %v", layout, err)
	}
	store := testStore(t)
	stage := t.TempDir()
	if err := os.Chmod(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ImportLayoutAndStage(ctx, layout.Directory, layout.IndexDigest, layout.ManifestDigest, layout.ManifestSize, stage, false); err == nil {
		t.Fatal("strict assembly unexpectedly accepted whiteouts")
	}
	result, err := store.ImportLayoutAndStage(ctx, layout.Directory, layout.IndexDigest, layout.ManifestDigest, layout.ManifestSize, stage, true)
	if err != nil || !result.DiffIDsVerified || result.ExecutionAuthorized {
		t.Fatalf("whiteout assembly refused: %+v %v", result, err)
	}
	for name, want := range map[string]string{"etc/keep": "preserved", "etc/new": "new", "etc/cache/new": "new"} {
		data, err := os.ReadFile(filepath.Join(result.Directory, name))
		if err != nil || string(data) != want {
			t.Fatalf("unexpected staged content for %s: %v", name, err)
		}
	}
	for _, name := range []string{"etc/old", "etc/cache/old", "etc/.wh.old", "etc/cache/.wh..wh..opq"} {
		if _, err := os.Lstat(filepath.Join(result.Directory, name)); !os.IsNotExist(err) {
			t.Fatalf("whiteout did not remove or exclude %s: %v", name, err)
		}
	}
}
