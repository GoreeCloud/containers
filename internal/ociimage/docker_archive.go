package ociimage

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var dockerArchiveID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DockerArchiveReport contains only verified metadata, not an imported image.
type DockerArchiveReport struct {
	ArchiveDigest            string `json:"archiveDigest"`
	SourceIndexDigest        string `json:"sourceIndexDigest,omitempty"`
	SourceManifestDigest     string `json:"sourceManifestDigest,omitempty"`
	ConfigDigest             string `json:"configDigest"`
	ManifestDigest           string `json:"manifestDigest"`
	ManifestSize             int64  `json:"manifestSize"`
	LayerCount               int    `json:"layerCount"`
	UniqueLayerCount         int    `json:"uniqueLayerCount"`
	Architecture             string `json:"architecture"`
	DiffIDsVerified          bool   `json:"diffIdsVerified"`
	SourceProvenanceVerified bool   `json:"sourceProvenanceVerified"`
	ExecutionAuthorized      bool   `json:"executionAuthorized"`
	WhiteoutPolicyEnabled    bool   `json:"whiteoutPolicyEnabled"`
	WhiteoutMarkersVerified  int    `json:"whiteoutMarkersVerified"`
}

// VerifyDockerSaveArchive accepts an independently pinned uncompressed,
// single-image legacy docker-save tar with raw layer.tar members. It streams
// the outer digest and inner layer verification in one pass, without
// extracting, writing to CAS, running an engine or trusting image tags.
func VerifyDockerSaveArchive(ctx context.Context, input io.Reader, archivePin string, size int64, configPin string) ([]byte, DockerArchiveReport, error) {
	return verifyDockerSaveArchive(ctx, input, archivePin, size, configPin, nil)
}

// offsets is private per-call state, usable only after successful verification.
func verifyDockerSaveArchive(ctx context.Context, input io.Reader, archivePin string, size int64, configPin string, offsets map[string]int64) ([]byte, DockerArchiveReport, error) {
	return verifyDockerSaveArchiveGraph(ctx, input, archivePin, size, configPin, offsets, nil, nil)
}

func verifyDockerSaveArchiveGraph(ctx context.Context, input io.Reader, archivePin string, size int64, configPin string, offsets map[string]int64, sourceAt io.ReaderAt, graph archiveGraphStage) ([]byte, DockerArchiveReport, error) {
	var empty DockerArchiveReport
	if graph != nil && (sourceAt == nil || offsets == nil) {
		return nil, empty, errors.New("graph source and offsets required")
	}
	if ctx == nil || input == nil || size <= 0 || size > maxTotalBytes ||
		!digestPattern.MatchString(archivePin) || !digestPattern.MatchString(configPin) {
		return nil, empty, errors.New("invalid Docker archive pin or bound")
	}
	h := sha256.New()
	source := &boundedLayerReader{ctx: ctx, reader: input, max: size}
	stream := &layerContextReader{ctx: ctx, reader: io.TeeReader(source, h)}
	tr := tar.NewReader(stream)
	seen := map[string]bool{}
	layers := map[string]ManifestDescriptor{}
	legacy := map[string]bool{}
	var manifest, config []byte
	configName := configPin[7:] + ".json"
	for {
		before := stream.readBytes
		padding := (512 - before%512) % 512
		entry, err := tr.Next()
		if err == io.EOF {
			if stream.readBytes-before != padding+1024 {
				return nil, empty, errors.New("incomplete Docker archive framing")
			}
			break
		}
		if err != nil || stream.readBytes-before != padding+512 || entry == nil || len(seen) >= 64 {
			return nil, empty, errors.New("invalid or extended Docker archive header")
		}
		name := entry.Name
		if entry.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if !validLayerName(name) || strings.Contains(name, "\\") || len(name) > 255 || seen[name] ||
			entry.Linkname != "" || entry.Size < 0 || entry.Mode&^int64(0777) != 0 ||
			entry.Uid < 0 || entry.Gid < 0 || len(entry.PAXRecords) != 0 || len(entry.Xattrs) != 0 {
			return nil, empty, errors.New("unsafe or duplicate Docker archive member")
		}
		seen[name] = true
		parent, base := path.Dir(name), path.Base(name)
		if entry.Typeflag == tar.TypeDir {
			if entry.Size != 0 || !dockerArchiveID.MatchString(name) {
				return nil, empty, errors.New("unsupported Docker archive directory")
			}
			legacy[name] = true
			continue
		}
		if entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA {
			return nil, empty, errors.New("unsupported Docker archive member type")
		}
		switch {
		case dockerArchiveID.MatchString(parent) && base == "layer.tar":
			if entry.Size <= 0 || entry.Size > MaxLayerCompressedBytes || len(layers) >= 8 {
				return nil, empty, errors.New("Docker layer exceeds preview bound")
			}
			offset := stream.readBytes
			lh := sha256.New()
			checked := &trackedLayerReader{input: tr, hash: lh}
			if graph != nil {
				_, err = io.Copy(io.Discard, checked)
			} else {
				_, err = InspectLayer(ctx, checked, MediaLayer)
			}
			if err != nil || checked.bytes != entry.Size {
				return nil, empty, errors.New("Docker layer outside supported raw tar subset")
			}
			layers[name] = ManifestDescriptor{MediaLayer, fmt.Sprintf("sha256:%x", lh.Sum(nil)), entry.Size}
			if offsets != nil {
				offsets[layers[name].Digest] = offset
			}
		case name == "manifest.json" || name == configName || name == "repositories" ||
			(dockerArchiveID.MatchString(parent) && (base == "json" || base == "VERSION")):
			if entry.Size <= 0 || entry.Size > maxMetadataBytes {
				return nil, empty, errors.New("Docker archive metadata exceeds bound")
			}
			offset := stream.readBytes
			raw, err := io.ReadAll(io.LimitReader(tr, entry.Size+1))
			if err != nil || int64(len(raw)) != entry.Size || !utf8.Valid(raw) {
				return nil, empty, errors.New("invalid Docker archive metadata")
			}
			switch name {
			case "manifest.json":
				manifest = raw
			case configName:
				config = raw
				if offsets != nil {
					offsets[configPin] = offset
				}
			case "repositories":
				if _, err := decodeObject(raw); err != nil {
					return nil, empty, errors.New("invalid legacy repositories metadata")
				}
			default:
				legacy[parent] = true
				if base == "VERSION" {
					if strings.TrimSpace(string(raw)) != "1.0" {
						return nil, empty, errors.New("unsupported legacy layer version")
					}
				} else if _, err := decodeObject(raw); err != nil {
					return nil, empty, errors.New("invalid legacy layer metadata")
				}
			}
		default:
			return nil, empty, errors.New("unsupported Docker archive member")
		}
	}
	// The tar reader stops at end markers; hash and check the remaining
	// bounded zero padding too, including the exact full archive size.
	trailer, err := io.ReadAll(io.LimitReader(stream, MaxLayerTrailingZeros+1))
	if err != nil || int64(len(trailer)) > MaxLayerTrailingZeros {
		return nil, empty, errors.New("invalid Docker archive trailer")
	}
	for _, b := range trailer {
		if b != 0 {
			return nil, empty, errors.New("nonzero Docker archive trailer")
		}
	}
	if stream.readBytes != size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != archivePin ||
		ctx.Err() != nil || len(manifest) == 0 || len(config) == 0 ||
		fmt.Sprintf("sha256:%x", sha256.Sum256(config)) != configPin {
		return nil, empty, errors.New("Docker archive or config pin mismatch")
	}
	if err := uniqueJSON(manifest); err != nil {
		return nil, empty, err
	}
	var images []map[string]json.RawMessage
	if json.Unmarshal(manifest, &images) != nil || len(images) != 1 {
		return nil, empty, errors.New("exactly one Docker archive image required")
	}
	m := images[0]
	cn, err := stringField(m, "Config")
	if err != nil || cn != configName || len(m) != 3 || m["RepoTags"] == nil {
		return nil, empty, errors.New("unsupported Docker archive manifest")
	}
	// Tags are parsed but deliberately never returned or used as identity.
	var tags []string
	var names []string
	if json.Unmarshal(m["RepoTags"], &tags) != nil || len(tags) > 64 ||
		json.Unmarshal(m["Layers"], &names) != nil || len(names) == 0 || len(names) != len(layers) {
		return nil, empty, errors.New("invalid Docker archive manifest references")
	}
	arch, ids, err := configDiffIDs(config, len(names))
	if err != nil {
		return nil, empty, err
	}
	ordered := make([]ManifestDescriptor, 0, len(names))
	used := map[string]bool{}
	digests := map[string]bool{}
	for i, name := range names {
		d, ok := layers[name]
		if !ok || used[name] || d.Digest != ids[i] {
			return nil, empty, errors.New("Docker archive layer reference or DiffID mismatch")
		}
		used[name] = true
		digests[d.Digest] = true
		ordered = append(ordered, d)
	}
	for name := range legacy {
		if !used[name+"/layer.tar"] {
			return nil, empty, errors.New("unreferenced legacy layer metadata")
		}
	}
	normalized := struct {
		SchemaVersion int                  `json:"schemaVersion"`
		MediaType     string               `json:"mediaType"`
		Config        ManifestDescriptor   `json:"config"`
		Layers        []ManifestDescriptor `json:"layers"`
	}{2, MediaManifest, ManifestDescriptor{MediaConfig, configPin, int64(len(config))}, ordered}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, empty, err
	}
	pin := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	if _, err := parsePinnedManifest(raw, pin, int64(len(raw))); err != nil {
		return nil, empty, err
	}
	markerCount := 0
	if graph != nil {
		graphLayers := make([]LayerInput, 0, len(ordered))
		for i, d := range ordered {
			offset, ok := offsets[d.Digest]
			if !ok || offset < 0 || offset > size || d.Size > size-offset {
				return nil, empty, errors.New("Docker layer range outside source")
			}
			graphLayers = append(graphLayers, LayerInput{Reader: io.NewSectionReader(sourceAt, offset, d.Size), Media: d.MediaType, Digest: d.Digest, Size: d.Size, DiffID: ids[i]})
		}
		r, err := graph(graphLayers)
		if err != nil {
			return nil, empty, err
		}
		if !r.DescriptorPinsVerified || !r.DiffIDsVerified || r.Layers != len(graphLayers) || r.ExecutionAuthorized {
			return nil, empty, errors.New("Docker archive graph verification incomplete")
		}
		markerCount = r.WhiteoutMarkers
	}
	return raw, DockerArchiveReport{
		ArchiveDigest: archivePin, ConfigDigest: configPin, ManifestDigest: pin,
		ManifestSize: int64(len(raw)), LayerCount: len(ordered), UniqueLayerCount: len(digests),
		Architecture: arch, DiffIDsVerified: true,
		WhiteoutPolicyEnabled: graph != nil, WhiteoutMarkersVerified: markerCount,
	}, nil
}
