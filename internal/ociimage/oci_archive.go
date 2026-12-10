package ociimage

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

type archiveBlob struct {
	offset int64
	size   int64
}

// VerifyOCIArchive accepts a restricted uncompressed OCI-layout tar,
// including Docker hybrid exports with inert legacy metadata sidecars.
// The caller pins the entire archive, index and selected direct manifest.
// All blob names are content hashes. Only the selected graph is interpreted.
func VerifyOCIArchive(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch string) ([]byte, DockerArchiveReport, error) {
	return VerifyOCIArchiveWithWhiteouts(ctx, input, archivePin, size, indexPin, manifestPin, arch, false)
}

// VerifyOCIArchiveWithWhiteouts optionally validates existing OCI whiteout
// syntax without applying deletion to any filesystem.
func VerifyOCIArchiveWithWhiteouts(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch string, whiteouts bool) ([]byte, DockerArchiveReport, error) {
	return verifyOCIArchive(ctx, input, archivePin, size, indexPin, manifestPin, arch, nil, whiteouts)
}

func verifyOCIArchive(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch string, offsets map[string]int64, whiteouts bool) ([]byte, DockerArchiveReport, error) {
	return verifyOCIArchiveGraph(ctx, input, archivePin, size, indexPin, manifestPin, arch, offsets, whiteouts, nil)
}

// The graph callback is private and must verify all ordered layer inputs.
// Existing verifier and materializer callers use the original strict policy.
func verifyOCIArchiveGraph(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch string, offsets map[string]int64, whiteouts bool, graph archiveGraphStage) ([]byte, DockerArchiveReport, error) {
	var empty DockerArchiveReport
	if ctx == nil || input == nil || size <= 0 || size > maxTotalBytes ||
		!digestPattern.MatchString(archivePin) || !digestPattern.MatchString(indexPin) ||
		!digestPattern.MatchString(manifestPin) || (arch != "amd64" && arch != "arm64") {
		return nil, empty, errors.New("invalid OCI archive pins or platform")
	}
	h := sha256.New()
	source := &boundedLayerReader{ctx: ctx, reader: io.NewSectionReader(input, 0, size+1), max: size}
	stream := &layerContextReader{ctx: ctx, reader: io.TeeReader(source, h)}
	tr := tar.NewReader(stream)
	seen := map[string]bool{}
	blobs := map[string]archiveBlob{}
	var index, marker []byte
	for {
		before := stream.readBytes
		padding := (512 - before%512) % 512
		entry, err := tr.Next()
		if err == io.EOF {
			if stream.readBytes-before != padding+1024 {
				return nil, empty, errors.New("incomplete OCI archive framing")
			}
			break
		}
		if err != nil || entry == nil || stream.readBytes-before != padding+512 || len(seen) >= 64 {
			return nil, empty, errors.New("invalid OCI archive header or entry count")
		}
		name := entry.Name
		if entry.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if seen[name] || !validLayerName(name) || strings.Contains(name, "\\") ||
			entry.Linkname != "" || entry.Mode&^int64(0777) != 0 ||
			entry.Uid < 0 || entry.Gid < 0 || len(entry.PAXRecords) != 0 || len(entry.Xattrs) != 0 {
			return nil, empty, errors.New("unsafe OCI archive member")
		}
		seen[name] = true
		if entry.Typeflag == tar.TypeDir {
			if entry.Size != 0 || (name != "blobs" && name != "blobs/sha256") {
				return nil, empty, errors.New("unsupported OCI archive directory")
			}
			continue
		}
		if (entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA) || entry.Size <= 0 {
			return nil, empty, errors.New("unsupported OCI archive member type")
		}
		if suffix, ok := strings.CutPrefix(name, "blobs/sha256/"); ok && dockerArchiveID.MatchString(suffix) {
			if entry.Size > MaxLayerCompressedBytes {
				return nil, empty, errors.New("OCI archive blob exceeds bound")
			}
			offset := stream.readBytes
			bh := sha256.New()
			n, err := io.Copy(bh, tr)
			pin := "sha256:" + suffix
			if err != nil || n != entry.Size || fmt.Sprintf("sha256:%x", bh.Sum(nil)) != pin {
				return nil, empty, errors.New("OCI archive blob digest mismatch")
			}
			blobs[pin] = archiveBlob{offset, entry.Size}
			continue
		}
		if name != "index.json" && name != "oci-layout" && name != "manifest.json" && name != "repositories" {
			return nil, empty, errors.New("unsupported OCI archive member")
		}
		if entry.Size > maxMetadataBytes {
			return nil, empty, errors.New("OCI archive metadata exceeds bound")
		}
		raw, err := io.ReadAll(io.LimitReader(tr, entry.Size+1))
		if err != nil || int64(len(raw)) != entry.Size || !utf8.Valid(raw) || uniqueJSON(raw) != nil {
			return nil, empty, errors.New("invalid OCI archive metadata")
		}
		switch name {
		case "index.json":
			index = raw
		case "oci-layout":
			marker = raw
		case "manifest.json":
			var rows []json.RawMessage
			if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 32 {
				return nil, empty, errors.New("invalid Docker sidecar")
			}
		case "repositories":
			if _, err := decodeObject(raw); err != nil {
				return nil, empty, errors.New("invalid repositories sidecar")
			}
		}
	}
	trailer, err := io.ReadAll(io.LimitReader(stream, MaxLayerTrailingZeros+1))
	if err != nil || int64(len(trailer)) > MaxLayerTrailingZeros {
		return nil, empty, errors.New("invalid OCI archive trailer")
	}
	for _, b := range trailer {
		if b != 0 {
			return nil, empty, errors.New("nonzero OCI archive trailer")
		}
	}
	if stream.readBytes != size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != archivePin ||
		len(index) == 0 || fmt.Sprintf("sha256:%x", sha256.Sum256(index)) != indexPin || ctx.Err() != nil {
		return nil, empty, errors.New("OCI archive or index pin mismatch")
	}
	layout, err := decodeObject(marker)
	if err != nil || len(layout) != 1 {
		return nil, empty, errors.New("invalid OCI layout marker")
	}
	if version, err := stringField(layout, "imageLayoutVersion"); err != nil || version != "1.0.0" {
		return nil, empty, errors.New("unsupported OCI archive layout version")
	}
	obj, err := decodeObject(index)
	if err != nil || schemaTwo(obj) != nil {
		return nil, empty, errors.New("invalid OCI archive index")
	}
	if _, ok := obj["mediaType"]; ok {
		m, err := stringField(obj, "mediaType")
		if err != nil || m != MediaIndex {
			return nil, empty, errors.New("unsupported OCI archive index type")
		}
	}
	for _, key := range []string{"artifactType", "subject"} {
		if _, ok := obj[key]; ok {
			return nil, empty, errors.New("artifact index unsupported")
		}
	}
	children, err := descriptors(obj["manifests"])
	if err != nil || len(children) == 0 || len(children) > 32 {
		return nil, empty, errors.New("invalid direct archive manifests")
	}
	var selected ManifestDescriptor
	indexSeen := map[string]bool{}
	for _, child := range children {
		d, err := parseDescriptor(child)
		if err != nil || (d.Media != MediaManifest && d.Media != dockerManifestMedia) ||
			d.Size <= 0 || d.Size > maxMetadataBytes || indexSeen[d.Digest] {
			return nil, empty, errors.New("invalid or duplicate archive index descriptor")
		}
		indexSeen[d.Digest] = true
		if _, ok := child["artifactType"]; ok {
			return nil, empty, errors.New("artifact descriptor unsupported")
		}
		if b, ok := blobs[d.Digest]; !ok || b.size != d.Size {
			return nil, empty, errors.New("missing direct archive manifest")
		}
		if d.Digest != manifestPin {
			continue
		}
		if p, ok := child["platform"]; ok {
			if err := archivePlatform(p, arch); err != nil {
				return nil, empty, err
			}
		}
		selected = ManifestDescriptor{d.Media, d.Digest, d.Size}
	}
	if selected.Digest == "" {
		return nil, empty, errors.New("pinned manifest not in archive index")
	}
	metadata := func(d ManifestDescriptor) ([]byte, error) {
		b, ok := blobs[d.Digest]
		if !ok || b.size != d.Size || b.size > maxMetadataBytes {
			return nil, errors.New("missing archive metadata descriptor")
		}
		raw, err := io.ReadAll(&layerContextReader{ctx: ctx, reader: io.NewSectionReader(input, b.offset, b.size)})
		if err != nil || int64(len(raw)) != d.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != d.Digest || !utf8.Valid(raw) {
			return nil, errors.New("archive metadata changed")
		}
		return raw, nil
	}
	raw, err := metadata(selected)
	if err != nil {
		return nil, empty, err
	}
	normalizedPin := selected.Digest
	if selected.MediaType == dockerManifestMedia {
		var translation DockerManifestTranslation
		raw, translation, err = TranslateDockerManifest(raw, selected.Digest, selected.Size)
		if err != nil {
			return nil, empty, err
		}
		normalizedPin = translation.NormalizedDigest
	} else {
		// OCI permits an omitted manifest mediaType. Accept only the exact
		// three-field form under an already pinned OCI index descriptor;
		// normalize to our existing explicit-media parser and retain both pins.
		obj, err := decodeObject(raw)
		if err != nil {
			return nil, empty, err
		}
		if _, present := obj["mediaType"]; !present {
			if len(obj) != 3 || obj["schemaVersion"] == nil || obj["config"] == nil || obj["layers"] == nil {
				return nil, empty, errors.New("unsupported implicit OCI manifest fields")
			}
			obj["mediaType"] = json.RawMessage(`"` + MediaManifest + `"`)
			raw, err = json.Marshal(obj)
			if err != nil {
				return nil, empty, err
			}
			normalizedPin = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
		}
	}
	m, err := parsePinnedManifest(raw, normalizedPin, int64(len(raw)))
	if err != nil || len(m.Layers) == 0 {
		return nil, empty, errors.New("unsupported selected archive manifest")
	}
	config, err := metadata(m.Config)
	if err != nil {
		return nil, empty, err
	}
	configArch, ids, err := configDiffIDs(config, len(m.Layers))
	if err != nil || configArch != arch {
		return nil, empty, errors.New("archive config platform mismatch")
	}
	cobj, err := decodeObject(config)
	if err != nil {
		return nil, empty, err
	}
	if _, ok := cobj["variant"]; ok {
		v, err := stringField(cobj, "variant")
		if err != nil || arch != "arm64" || v != "v8" {
			return nil, empty, errors.New("unsupported archive config variant")
		}
	}
	digests := map[string]bool{}
	var graphLayers []LayerInput
	markerCount := 0
	var whiteoutMarkerCheck func(string) error
	if whiteouts {
		whiteoutMarkerCheck = func(name string) error {
			if _, err := parseWhiteout(name); err != nil {
				return err
			}
			markerCount++
			return nil
		}
	}
	for i, d := range m.Layers {
		b, ok := blobs[d.Digest]
		if !ok || b.size != d.Size {
			return nil, empty, errors.New("missing archive layer descriptor")
		}
		if graph != nil {
			if b.offset < 0 || b.offset > size || b.size > size-b.offset {
				return nil, empty, errors.New("archive layer range outside source")
			}
			graphLayers = append(graphLayers, LayerInput{Reader: io.NewSectionReader(input, b.offset, b.size), Media: d.MediaType, Digest: d.Digest, Size: d.Size, DiffID: ids[i]})
			digests[d.Digest] = true
			continue
		}
		tracked := &trackedLayerReader{input: io.NewSectionReader(input, b.offset, b.size), hash: sha256.New()}
		decoded := sha256.New()
		_, err := inspectLayerPolicy(ctx, tracked, d.MediaType, nil, decoded, whiteoutMarkerCheck)
		if err != nil || tracked.bytes != d.Size || fmt.Sprintf("sha256:%x", tracked.hash.Sum(nil)) != d.Digest ||
			fmt.Sprintf("sha256:%x", decoded.Sum(nil)) != ids[i] {
			return nil, empty, errors.New("archive layer or DiffID verification failed")
		}
		digests[d.Digest] = true
		if offsets != nil {
			offsets[d.Digest] = b.offset
		}
	}
	if ctx.Err() != nil {
		return nil, empty, ctx.Err()
	}
	if graph != nil {
		r, err := graph(graphLayers)
		if err != nil {
			return nil, empty, err
		}
		if !r.DescriptorPinsVerified || !r.DiffIDsVerified || r.Layers != len(graphLayers) || r.ExecutionAuthorized {
			return nil, empty, errors.New("archive graph verification incomplete")
		}
		markerCount = r.WhiteoutMarkers
		whiteouts = true
	}
	if offsets != nil {
		offsets[m.Config.Digest] = blobs[m.Config.Digest].offset
	}
	return raw, DockerArchiveReport{
		ArchiveDigest: archivePin, SourceIndexDigest: indexPin, SourceManifestDigest: manifestPin,
		ConfigDigest: m.Config.Digest, ManifestDigest: normalizedPin, ManifestSize: int64(len(raw)),
		LayerCount: len(m.Layers), UniqueLayerCount: len(digests), Architecture: arch, DiffIDsVerified: true,
		WhiteoutPolicyEnabled: whiteouts, WhiteoutMarkersVerified: markerCount,
	}, nil
}

func archivePlatform(raw []byte, arch string) error {
	p, err := decodeObject(raw)
	if err != nil {
		return err
	}
	for k := range p {
		if k != "os" && k != "architecture" && k != "variant" {
			return errors.New("unsupported archive platform constraint")
		}
	}
	osName, err := stringField(p, "os")
	if err != nil || osName != "linux" {
		return errors.New("archive platform OS mismatch")
	}
	a, err := stringField(p, "architecture")
	if err != nil || a != arch {
		return errors.New("archive platform architecture mismatch")
	}
	if _, ok := p["variant"]; ok {
		v, err := stringField(p, "variant")
		if err != nil || arch != "arm64" || v != "v8" {
			return errors.New("unsupported archive platform variant")
		}
	}
	return nil
}
