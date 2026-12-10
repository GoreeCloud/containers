package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageVerifyDockerArchiveCLI(t *testing.T) {
	type member struct {
		name string
		data []byte
	}
	archive := func(members ...member) []byte {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, m := range members {
			if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0600, Size: int64(len(m.data)), Format: tar.FormatUSTAR}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(m.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	digest := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	layer := archive(member{"etc/example", []byte("fixture")})
	layerPath := strings.Repeat("a", 64) + "/layer.tar"
	config, err := json.Marshal(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{digest(layer)}}})
	if err != nil {
		t.Fatal(err)
	}
	configName := digest(config)[7:] + ".json"
	manifest, err := json.Marshal([]map[string]any{{"Config": configName, "RepoTags": []string{"private-fixture:latest"}, "Layers": []string{layerPath}}})
	if err != nil {
		t.Fatal(err)
	}
	raw := archive(member{layerPath, layer}, member{configName, config}, member{"manifest.json", manifest})
	dir := t.TempDir()
	source := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"image", "verify-docker-archive", source, digest(raw), fmt.Sprint(len(raw)), digest(config)}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report["diffIdsVerified"] != true ||
		report["executionAuthorized"] != false || report["sourceProvenanceVerified"] != false ||
		strings.Contains(out.String(), "private-fixture") {
		t.Fatalf("unexpected archive report: %s %v", out.String(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("read-only verification produced files")
	}
	if os.Geteuid() != 0 {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		materialize := append([]string(nil), args...)
		materialize[1] = "materialize-docker-archive"
		materialize = append(materialize, parent, "--experimental")
		out.Reset()
		if err := run(materialize[:len(materialize)-1], &out); err == nil {
			t.Fatal("missing experimental opt-in accepted")
		}
		out.Reset()
		if err := run(materialize, &out); err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result["diffIdsVerified"] != true ||
			result["executionAuthorized"] != false || result["verifiedBlobs"] != float64(3) {
			t.Fatalf("unexpected materialization result: %s %v", out.String(), err)
		}
		path, ok := result["directory"].(string)
		if !ok || filepath.Dir(path) != parent {
			t.Fatal("unexpected private layout location")
		}
		if _, err := os.Stat(filepath.Join(path, "index.json")); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(dir, "alias.tar")
	if err := os.Symlink(source, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		index int
		value string
	}{
		{2, alias}, {2, "relative.tar"}, {3, digest(layer)}, {4, "01"},
		{4, fmt.Sprint(len(raw) - 1)}, {5, digest(layer)},
	} {
		bad := append([]string(nil), args...)
		bad[tc.index] = tc.value
		out.Reset()
		if err := run(bad, &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe or mismatched input accepted")
		}
	}
}
