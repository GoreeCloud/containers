package ociimage

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestTranslateDockerManifest(t *testing.T) {
	config := "sha256:" + strings.Repeat("a", 64)
	first := "sha256:" + strings.Repeat("b", 64)
	second := "sha256:" + strings.Repeat("c", 64)
	raw := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":128},"layers":[{"mediaType":%q,"digest":%q,"size":256},{"mediaType":%q,"digest":%q,"size":512}]}`,
		dockerManifestMedia, dockerConfigMedia, config, dockerLayerMedia, first, dockerLayerMedia, second)
	pin := func(b string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(b))) }
	b, r, err := TranslateDockerManifest([]byte(raw), pin(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if r.SourceDigest != pin(raw) || r.NormalizedDigest != pin(string(b)) ||
		r.NormalizedDigest == r.SourceDigest || r.NormalizedSize != int64(len(b)) ||
		r.LayerCount != 2 || r.ExecutionAuthorized || r.SourceProvenanceVerified {
		t.Fatalf("invalid translation report: %+v", r)
	}
	m, err := parsePinnedManifest(b, r.NormalizedDigest, r.NormalizedSize)
	if err != nil || m.Config.Digest != config || m.Config.Size != 128 ||
		m.Config.MediaType != MediaConfig || len(m.Layers) != 2 ||
		m.Layers[0] != (ManifestDescriptor{MediaLayerGzip, first, 256}) ||
		m.Layers[1] != (ManifestDescriptor{MediaLayerGzip, second, 512}) {
		t.Fatalf("descriptor identity lost: %+v %v", m, err)
	}
	b2, _, err := TranslateDockerManifest([]byte(raw), pin(raw), int64(len(raw)))
	if err != nil || string(b2) != string(b) {
		t.Fatal("translation not deterministic")
	}
	for _, tc := range []struct {
		name, raw string
	}{
		{"foreign layer", strings.Replace(raw, dockerLayerMedia, "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", 1)},
		{"external URL", strings.Replace(raw, `"size":256`, `"size":256,"urls":["https://example.invalid/layer"]`, 1)},
		{"duplicate key", strings.Replace(raw, `"size":128`, `"size":128,"size":129`, 1)},
		{"schema one", strings.Replace(raw, `"schemaVersion":2`, `"schemaVersion":1`, 1)},
		{"unknown top field", strings.Replace(raw, `"schemaVersion":2`, `"schemaVersion":2,"extra":true`, 1)},
		{"conflicting layer digest", strings.Replace(raw, second, first, 1)},
		{"zero size", strings.Replace(raw, `"size":256`, `"size":0`, 1)},
		{"trailing data", raw + "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := TranslateDockerManifest([]byte(tc.raw), pin(tc.raw), int64(len(tc.raw))); err == nil {
				t.Fatal("unsupported input accepted")
			}
		})
	}
	if _, _, err := TranslateDockerManifest([]byte(raw), config, int64(len(raw))); err == nil {
		t.Fatal("wrong source digest accepted")
	}
	if _, _, err := TranslateDockerManifest([]byte(raw), pin(raw), int64(len(raw))+1); err == nil {
		t.Fatal("wrong source size accepted")
	}
}
