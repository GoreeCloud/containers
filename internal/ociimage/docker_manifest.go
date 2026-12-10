package ociimage

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	dockerManifestMedia = "application/vnd.docker.distribution.manifest.v2+json"
	dockerConfigMedia   = "application/vnd.docker.container.image.v1+json"
	dockerLayerMedia    = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

// DockerManifestTranslation describes metadata only, not a verified image.
type DockerManifestTranslation struct {
	SourceDigest             string
	NormalizedDigest         string
	NormalizedSize           int64
	LayerCount               int
	ExecutionAuthorized      bool
	SourceProvenanceVerified bool
}

// TranslateDockerManifest converts only a pinned, single-image Docker
// distribution schema 2 manifest. It preserves config/layer digests, sizes
// and layer order. The new manifest has a different identity and does not
// inherit source signatures. No blob retrieval, import or execution occurs.
func TranslateDockerManifest(raw []byte, pin string, size int64) ([]byte, DockerManifestTranslation, error) {
	var empty DockerManifestTranslation
	if size <= 0 || size > maxMetadataBytes || int64(len(raw)) != size ||
		!digestPattern.MatchString(pin) || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != pin || !utf8.Valid(raw) {
		return nil, empty, errors.New("invalid pinned Docker manifest")
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return nil, empty, err
	}
	if len(obj) != 4 || schemaTwo(obj) != nil {
		return nil, empty, errors.New("unsupported Docker manifest fields")
	}
	if m, err := stringField(obj, "mediaType"); err != nil || m != dockerManifestMedia {
		return nil, empty, errors.New("unsupported Docker manifest media type")
	}
	convert := func(obj map[string]json.RawMessage, from, to string) (ManifestDescriptor, error) {
		// In particular, do not admit foreign layers, descriptor URLs,
		// inline data, artifact subjects, or unknown extensions.
		if len(obj) != 3 || obj["mediaType"] == nil || obj["digest"] == nil || obj["size"] == nil {
			return ManifestDescriptor{}, errors.New("unsupported Docker descriptor fields")
		}
		d, err := parseDescriptor(obj)
		if err != nil || d.Media != from || d.Size <= 0 {
			return ManifestDescriptor{}, errors.New("unsupported Docker descriptor")
		}
		return ManifestDescriptor{to, d.Digest, d.Size}, nil
	}
	var config map[string]json.RawMessage
	if json.Unmarshal(obj["config"], &config) != nil {
		return nil, empty, errors.New("invalid Docker config")
	}
	cd, err := convert(config, dockerConfigMedia, MediaConfig)
	if err != nil {
		return nil, empty, err
	}
	layers, err := descriptors(obj["layers"])
	if err != nil || len(layers) == 0 || len(layers) > 8 {
		return nil, empty, errors.New("unsupported Docker layer count")
	}
	normalized := struct {
		SchemaVersion int                  `json:"schemaVersion"`
		MediaType     string               `json:"mediaType"`
		Config        ManifestDescriptor   `json:"config"`
		Layers        []ManifestDescriptor `json:"layers"`
	}{2, MediaManifest, cd, []ManifestDescriptor{}}
	for _, layer := range layers {
		d, err := convert(layer, dockerLayerMedia, MediaLayerGzip)
		if err != nil {
			return nil, empty, err
		}
		normalized.Layers = append(normalized.Layers, d)
	}
	result, err := json.Marshal(normalized)
	if err != nil {
		return nil, empty, err
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(result))
	// Reuse the existing OCI parser and all its descriptor bounds.
	if _, err = parsePinnedManifest(result, digest, int64(len(result))); err != nil {
		return nil, empty, err
	}
	return result, DockerManifestTranslation{
		SourceDigest: pin, NormalizedDigest: digest, NormalizedSize: int64(len(result)),
		LayerCount: len(normalized.Layers),
	}, nil
}
