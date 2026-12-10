package ociimage

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// changedArchiveReader simulates source mutation between the full archive
// verification pass and the descriptor-addressed copy pass.
type changedArchiveReader struct {
	data    []byte
	high    int64
	changed bool
}

func (r *changedArchiveReader) ReadAt(p []byte, off int64) (int, error) {
	if off < r.high {
		r.changed = true
	}
	n, err := bytes.NewReader(r.data).ReadAt(p, off)
	if off+int64(n) > r.high {
		r.high = off + int64(n)
	}
	if r.changed && n > 0 {
		p[0] ^= 0x01
	}
	return n, err
}

func TestMaterializeDockerLayout(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("private nonroot store required")
	}
	ctx := context.Background()
	lower := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{{"etc/lower", []byte("lower")}})
	upper := dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{{"etc/upper", []byte("upper")}})
	first := strings.Repeat("a", 64) + "/layer.tar"
	second := strings.Repeat("b", 64) + "/layer.tar"
	fixture := func(layer []byte) ([]byte, string) {
		t.Helper()
		config, err := json.Marshal(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{dockerArchiveFixturePin(lower), dockerArchiveFixturePin(layer)}}})
		if err != nil {
			t.Fatal(err)
		}
		pin := dockerArchiveFixturePin(config)
		name := pin[7:] + ".json"
		manifest, err := json.Marshal([]map[string]any{{"Config": name, "RepoTags": []string{"fixture:latest"}, "Layers": []string{first, second}}})
		if err != nil {
			t.Fatal(err)
		}
		return dockerArchiveFixtureTar(t, []dockerArchiveFixtureEntry{{first, lower}, {second, layer}, {name, config}, {"manifest.json", manifest}}), pin
	}
	raw, configPin := fixture(upper)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := MaterializeDockerLayout(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(raw), int64(len(raw)), configPin, parent)
	if err != nil || !r.DiffIDsVerified || r.VerifiedBlobs != 4 || r.UniqueLayerCount != 2 ||
		r.ExecutionAuthorized || r.SourceProvenanceVerified {
		t.Fatalf("invalid layout result: %+v %v", r, err)
	}
	s := testStore(t)
	stage := t.TempDir()
	if err := os.Chmod(stage, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		imported, err := s.ImportLayoutAndStage(ctx, r.Directory, r.IndexDigest, r.ManifestDigest, r.ManifestSize, stage, false)
		if err != nil || !imported.DiffIDsVerified || imported.ExecutionAuthorized ||
			(i == 0 && (imported.ImportedBlobs != 4 || imported.ReusedBlobs != 0)) ||
			(i == 1 && (imported.ImportedBlobs != 0 || imported.ReusedBlobs != 4)) {
			t.Fatalf("invalid import: %+v %v", imported, err)
		}
		for _, n := range []string{"lower", "upper"} {
			b, err := os.ReadFile(filepath.Join(imported.Directory, "etc", n))
			if err != nil || string(b) != n {
				t.Fatalf("staged content mismatch: %v", err)
			}
		}
	}
	duplicate, pin := fixture(lower)
	d, err := MaterializeDockerLayout(ctx, bytes.NewReader(duplicate), dockerArchiveFixturePin(duplicate), int64(len(duplicate)), pin, parent)
	if err != nil || d.VerifiedBlobs != 3 || d.LayerCount != 2 || d.UniqueLayerCount != 1 {
		t.Fatalf("duplicate layer materialization: %+v %v", d, err)
	}
	entries, err := os.ReadDir(filepath.Join(d.Directory, "blobs/sha256"))
	if err != nil || len(entries) != 3 {
		t.Fatal("duplicate layer bytes were not consolidated")
	}
	before, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = MaterializeDockerLayout(ctx, bytes.NewReader(raw), dockerArchiveFixturePin(lower), int64(len(raw)), configPin, parent); err == nil {
		t.Fatal("wrong archive pin accepted")
	}
	after, err := os.ReadDir(parent)
	if err != nil || len(before) != len(after) {
		t.Fatal("unverified source allocated a layout")
	}
	failed, err := MaterializeDockerLayout(ctx, &changedArchiveReader{data: raw}, dockerArchiveFixturePin(raw), int64(len(raw)), configPin, parent)
	if err == nil || failed.IndexDigest != "" || failed.DiffIDsVerified || failed.Directory == "" {
		t.Fatalf("source mutation not refused: %+v %v", failed, err)
	}
	if _, err = os.Stat(filepath.Join(failed.Directory, "index.json")); !os.IsNotExist(err) {
		t.Fatal("failed copy published an index")
	}
}
