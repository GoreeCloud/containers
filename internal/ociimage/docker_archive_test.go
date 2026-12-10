package ociimage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type dockerArchiveFixtureEntry struct {
	name string
	body []byte
}

func dockerArchiveFixtureTar(t *testing.T, entries []dockerArchiveFixtureEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(e.body)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func dockerArchiveFixturePin(b []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

func TestVerifyDockerSaveArchive(t *testing.T) {
	layer := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{{"etc/example", []byte("inert fixture")}})
	d := dockerArchiveFixturePin(layer)
	first := strings.Repeat("a", 64) + "/layer.tar"
	second := strings.Repeat("b", 64) + "/layer.tar"
	fixture := func(ids, refs []string, extras ...dockerArchiveFixtureEntry) ([]byte, string) {
		t.Helper()
		config, err := json.Marshal(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": ids}})
		if err != nil {
			t.Fatal(err)
		}
		pin := dockerArchiveFixturePin(config)
		name := pin[7:] + ".json"
		manifest, err := json.Marshal([]map[string]any{{"Config": name, "RepoTags": []string{"fixture:latest"}, "Layers": refs}})
		if err != nil {
			t.Fatal(err)
		}
		return dockerArchiveFixtureTar(t, append([]dockerArchiveFixtureEntry{
			{first, layer}, {second, layer}, {name, config}, {"manifest.json", manifest},
		}, extras...)), pin
	}
	raw, config := fixture([]string{d, d}, []string{first, second})
	run := func(raw []byte, config string) ([]byte, DockerArchiveReport, error) {
		return VerifyDockerSaveArchive(context.Background(), bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), config)
	}
	b, r, err := run(raw, config)
	if err != nil {
		t.Fatal(err)
	}
	if r.ArchiveDigest != dockerArchiveFixturePin(raw) || r.ConfigDigest != config ||
		r.ManifestDigest != dockerArchiveFixturePin(b) || r.ManifestSize != int64(len(b)) ||
		r.Architecture != "amd64" || r.LayerCount != 2 || r.UniqueLayerCount != 1 ||
		!r.DiffIDsVerified || r.ExecutionAuthorized || r.SourceProvenanceVerified {
		t.Fatalf("unexpected archive report: %+v", r)
	}
	m, err := parsePinnedManifest(b, r.ManifestDigest, r.ManifestSize)
	if err != nil || m.Config.Digest != config || len(m.Layers) != 2 ||
		m.Layers[0] != (ManifestDescriptor{MediaLayer, d, int64(len(layer))}) || m.Layers[1] != m.Layers[0] {
		t.Fatalf("unexpected manifest: %+v %v", m, err)
	}
	again, _, err := run(raw, config)
	if err != nil || !bytes.Equal(b, again) {
		t.Fatal("archive normalization was not deterministic")
	}
	for _, tc := range []struct {
		name  string
		ids   []string
		refs  []string
		extra []dockerArchiveFixtureEntry
	}{
		{"wrong DiffID", []string{d, "sha256:" + strings.Repeat("0", 64)}, []string{first, second}, nil},
		{"duplicate reference", []string{d, d}, []string{first, first}, nil},
		{"missing reference", []string{d}, []string{first}, nil},
		{"unknown member", []string{d, d}, []string{first, second}, []dockerArchiveFixtureEntry{{"unknown", []byte("x")}}},
		{"traversal", []string{d, d}, []string{first, second}, []dockerArchiveFixtureEntry{{"../escape", []byte("x")}}},
		{"duplicate member", []string{d, d}, []string{first, second}, []dockerArchiveFixtureEntry{{first, layer}}},
		{"unreferenced metadata", []string{d, d}, []string{first, second}, []dockerArchiveFixtureEntry{{strings.Repeat("c", 64) + "/VERSION", []byte("1.0")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pin := fixture(tc.ids, tc.refs, tc.extra...)
			if _, _, err := run(b, pin); err == nil {
				t.Fatal("unsupported archive accepted")
			}
		})
	}
	for _, b := range [][]byte{raw[:len(raw)-512], append(bytes.Clone(raw), 1)} {
		if _, _, err := run(b, config); err == nil {
			t.Fatal("invalid archive framing accepted")
		}
	}
	if _, _, err := run(raw, "sha256:"+strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong config pin accepted")
	}
	if _, _, err := VerifyDockerSaveArchive(context.Background(), bytes.NewReader(raw), d, int64(len(raw)), config); err == nil {
		t.Fatal("wrong archive pin accepted")
	}
	if _, _, err := VerifyDockerSaveArchive(context.Background(), bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)-1), config); err == nil {
		t.Fatal("wrong archive size accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := VerifyDockerSaveArchive(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), config); err == nil {
		t.Fatal("canceled archive read accepted")
	}
}
