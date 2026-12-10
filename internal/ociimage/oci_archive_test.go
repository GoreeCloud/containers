package ociimage

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyOCIArchive(t *testing.T) {
	ctx := context.Background()
	layer := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{{"etc/fixture", []byte("inert")}})
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	if _, err := z.Write(layer); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	descriptor := func(media string, b []byte) ManifestDescriptor {
		return ManifestDescriptor{media, dockerArchiveFixturePin(b), int64(len(b))}
	}
	fixture := func(badDiff, docker, implicit bool) ([]dockerArchiveFixtureEntry, string, string, string) {
		t.Helper()
		entries := []dockerArchiveFixtureEntry{{"oci-layout", []byte("{\"imageLayoutVersion\":\"1.0.0\"}")}}
		put := func(media string, raw []byte) ManifestDescriptor {
			d := descriptor(media, raw)
			entries = append(entries, dockerArchiveFixtureEntry{"blobs/sha256/" + d.Digest[7:], raw})
			return d
		}
		l := put(MediaLayerGzip, compressed.Bytes())
		dockerLayer := l
		if docker {
			dockerLayer.MediaType = dockerLayerMedia
		}
		children := []map[string]any{}
		pins := []string{}
		for _, arch := range []string{"amd64", "arm64"} {
			diff := dockerArchiveFixturePin(layer)
			if badDiff && arch == "amd64" {
				diff = "sha256:" + strings.Repeat("0", 64)
			}
			config := put(MediaConfig, encode(map[string]any{"os": "linux", "architecture": arch, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{diff}}}))
			media, layerDescriptor := MediaManifest, l
			if docker && arch == "amd64" {
				media, layerDescriptor = dockerManifestMedia, dockerLayer
				config.MediaType = dockerConfigMedia
			}
			manifest := map[string]any{"schemaVersion": 2, "mediaType": media, "config": config, "layers": []ManifestDescriptor{layerDescriptor}}
			if arch == "arm64" && implicit {
				delete(manifest, "mediaType") // Podman OCI export omits this optional field.
			}
			m := put(media, encode(manifest))
			pins = append(pins, m.Digest)
			children = append(children, map[string]any{"mediaType": m.MediaType, "digest": m.Digest, "size": m.Size, "platform": map[string]string{"os": "linux", "architecture": arch}})
		}
		index := encode(map[string]any{"schemaVersion": 2, "mediaType": MediaIndex, "manifests": children})
		entries = append(entries, dockerArchiveFixtureEntry{"index.json", index}, dockerArchiveFixtureEntry{"manifest.json", []byte("[]")})
		return entries, dockerArchiveFixturePin(index), pins[0], pins[1]
	}
	entries, index, amd, arm := fixture(false, true, true)
	raw := dockerArchiveFixtureTar(t, entries)
	run := func(data []byte, ip, mp, arch string) ([]byte, DockerArchiveReport, error) {
		return VerifyOCIArchive(ctx, bytes.NewReader(data), dockerArchiveFixturePin(data), int64(len(data)), ip, mp, arch)
	}
	for _, tc := range []struct {
		arch string
		pin  string
	}{
		{"amd64", amd},
		{"arm64", arm},
	} {
		b, r, err := run(raw, index, tc.pin, tc.arch)
		if err != nil || !r.DiffIDsVerified || r.Architecture != tc.arch ||
			r.SourceIndexDigest != index || r.SourceManifestDigest != tc.pin ||
			r.ManifestDigest != dockerArchiveFixturePin(b) || r.LayerCount != 1 ||
			r.ExecutionAuthorized || r.SourceProvenanceVerified {
			t.Fatalf("unexpected archive result: %+v %v", r, err)
		}
		if r.ManifestDigest == tc.pin {
			t.Fatal("normalized manifest must retain distinct source identity")
		}
		m, err := parsePinnedManifest(b, r.ManifestDigest, r.ManifestSize)
		if err != nil || len(m.Layers) != 1 || m.Layers[0] != descriptor(MediaLayerGzip, compressed.Bytes()) {
			t.Fatalf("gzip descriptor changed: %+v %v", m, err)
		}
	}
	explicitEntries, explicitIndex, _, explicitARM := fixture(false, false, false)
	explicitRaw := dockerArchiveFixtureTar(t, explicitEntries)
	if _, r, err := run(explicitRaw, explicitIndex, explicitARM, "arm64"); err != nil || r.ManifestDigest != explicitARM {
		t.Fatalf("explicit OCI manifest identity changed: %+v %v", r, err)
	}
	if _, _, err := run(raw, index, amd, "arm64"); err == nil {
		t.Fatal("wrong platform accepted")
	}
	for _, bad := range []struct {
		ip string
		mp string
	}{
		{"sha256:" + strings.Repeat("0", 64), amd},
		{index, "sha256:" + strings.Repeat("0", 64)},
	} {
		if _, _, err := run(raw, bad.ip, bad.mp, "amd64"); err == nil {
			t.Fatal("incorrect pin accepted")
		}
	}
	badEntries, badIndex, badAMD, _ := fixture(true, false, false)
	if _, _, err := run(dockerArchiveFixtureTar(t, badEntries), badIndex, badAMD, "amd64"); err == nil {
		t.Fatal("incorrect decoded DiffID accepted")
	}
	badEntries = append([]dockerArchiveFixtureEntry(nil), entries...)
	badEntries[1].body = bytes.Clone(badEntries[1].body)
	badEntries[1].body[0] ^= 1
	for _, bad := range [][]dockerArchiveFixtureEntry{
		badEntries,
		append(append([]dockerArchiveFixtureEntry(nil), entries...), entries[1]),
		append(append([]dockerArchiveFixtureEntry(nil), entries...), dockerArchiveFixtureEntry{"../escape", []byte("x")}),
	} {
		if _, _, err := run(dockerArchiveFixtureTar(t, bad), index, amd, "amd64"); err == nil {
			t.Fatal("unsafe archive accepted")
		}
	}
	if os.Geteuid() == 0 {
		return
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := MaterializeOCIArchiveLayout(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), index, amd, "amd64", parent)
	if err != nil || !r.DiffIDsVerified || r.VerifiedBlobs != 3 || r.ExecutionAuthorized {
		t.Fatalf("materialization failed: %+v %v", r, err)
	}
	s := testStore(t)
	stage := t.TempDir()
	if err := os.Chmod(stage, 0700); err != nil {
		t.Fatal(err)
	}
	imported, err := s.ImportLayoutAndStage(ctx, r.Directory, r.IndexDigest, r.ManifestDigest, r.ManifestSize, stage, false)
	if err != nil || imported.ImportedBlobs != 3 || !imported.DiffIDsVerified || imported.ExecutionAuthorized {
		t.Fatalf("import failed: %+v %v", imported, err)
	}
	got, err := os.ReadFile(filepath.Join(imported.Directory, "etc", "fixture"))
	if err != nil || string(got) != "inert" {
		t.Fatal("staged gzip layer content mismatch")
	}
}
