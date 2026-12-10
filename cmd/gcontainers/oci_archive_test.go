package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/GoreeCloud/containers/internal/ociimage"
)

func TestOCIArchiveCLI(t *testing.T) {
	var outer bytes.Buffer
	w := tar.NewWriter(&outer)
	write := func(w *tar.Writer, name string, b []byte) {
		t.Helper()
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pin := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	put := func(media string, b []byte) ociimage.ManifestDescriptor {
		d := ociimage.ManifestDescriptor{MediaType: media, Digest: pin(b), Size: int64(len(b))}
		write(w, "blobs/sha256/"+d.Digest[7:], b)
		return d
	}
	var layer bytes.Buffer
	lw := tar.NewWriter(&layer)
	write(lw, "fixture", []byte("inert"))
	if err := lw.Close(); err != nil {
		t.Fatal(err)
	}
	l := put(ociimage.MediaLayer, layer.Bytes())
	c := put(ociimage.MediaConfig, encode(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{l.Digest}}}))
	m := put(ociimage.MediaManifest, encode(map[string]any{"schemaVersion": 2, "mediaType": ociimage.MediaManifest, "config": c, "layers": []ociimage.ManifestDescriptor{l}}))
	index := encode(map[string]any{"schemaVersion": 2, "mediaType": ociimage.MediaIndex, "manifests": []ociimage.ManifestDescriptor{m}})
	write(w, "index.json", index)
	write(w, "oci-layout", []byte("{\"imageLayoutVersion\":\"1.0.0\"}"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(source, outer.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"image", "verify-oci-archive", source, pin(outer.Bytes()), fmt.Sprint(outer.Len()), pin(index), m.Digest, "amd64"}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r["diffIdsVerified"] != true || r["sourceIndexDigest"] != pin(index) || r["executionAuthorized"] != false {
		t.Fatalf("unexpected verification: %s %v", out.String(), err)
	}
	out.Reset()
	if err := run(append(append([]string(nil), args...), "--whiteouts"), &out); err != nil {
		t.Fatal(err)
	}
	r = nil
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r["whiteoutPolicyEnabled"] != true || r["whiteoutMarkersVerified"] != float64(0) {
		t.Fatalf("unexpected opt-in verification: %s %v", out.String(), err)
	}
	out.Reset()
	if err := run(append(append([]string(nil), args...), "--unknown"), &out); err == nil || out.Len() != 0 {
		t.Fatal("unknown option accepted")
	}
	bad := append([]string(nil), args...)
	bad[7] = "arm64"
	out.Reset()
	if err := run(bad, &out); err == nil || out.Len() != 0 {
		t.Fatal("wrong platform accepted")
	}
	if os.Geteuid() == 0 {
		return
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	args[1] = "materialize-oci-archive"
	args = append(args, parent)
	if err := run(args, &out); err == nil {
		t.Fatal("missing experimental opt-in accepted")
	}
	out.Reset()
	if err := run(append(args, "--whiteouts", "--experimental"), &out); err != nil {
		t.Fatal(err)
	}
	r = nil
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r["verifiedBlobs"] != float64(3) || r["executionAuthorized"] != false || r["whiteoutPolicyEnabled"] != true {
		t.Fatalf("unexpected materialization: %s %v", out.String(), err)
	}
}
