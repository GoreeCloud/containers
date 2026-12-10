package ociimage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type DockerLayoutReport struct {
	Directory     string `json:"directory"`
	IndexDigest   string `json:"indexDigest"`
	VerifiedBlobs int    `json:"verifiedBlobs"`
	VerifiedBytes int64  `json:"verifiedBytes"`
	DockerArchiveReport
}

// MaterializeDockerLayout writes only content-addressed blobs and fixed OCI
// metadata into a fresh private directory. No archive member name is used
// as a destination path. The caller owns source lifetime/revision checks.
// Source must be seekable and stable; the second pass rehashes every copied
// blob. Failures retain incomplete private evidence, not a successful report.
func MaterializeDockerLayout(ctx context.Context, input io.ReaderAt, archivePin string, size int64, configPin, parent string) (DockerLayoutReport, error) {
	return materializeArchiveLayout(ctx, input, size, parent, func(offsets map[string]int64) ([]byte, DockerArchiveReport, error) {
		return verifyDockerSaveArchive(ctx, io.NewSectionReader(input, 0, size+1), archivePin, size, configPin, offsets)
	})
}

// MaterializeOCIArchiveLayout selects a pinned image from a digest-addressed
// tar and copies only the independently verified selected image graph.
func MaterializeOCIArchiveLayout(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch, parent string) (DockerLayoutReport, error) {
	return MaterializeOCIArchiveLayoutWithWhiteouts(ctx, input, archivePin, size, indexPin, manifestPin, arch, parent, false)
}

// MaterializeOCIArchiveLayoutWithWhiteouts preserves verified markers as
// inert blob bytes. Only the separate opt-in assembler applies them.
func MaterializeOCIArchiveLayoutWithWhiteouts(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch, parent string, whiteouts bool) (DockerLayoutReport, error) {
	return materializeArchiveLayout(ctx, input, size, parent, func(offsets map[string]int64) ([]byte, DockerArchiveReport, error) {
		return verifyOCIArchive(ctx, input, archivePin, size, indexPin, manifestPin, arch, offsets, whiteouts)
	})
}

func materializeArchiveLayout(ctx context.Context, input io.ReaderAt, size int64, parent string, verify func(map[string]int64) ([]byte, DockerArchiveReport, error)) (report DockerLayoutReport, err error) {
	if ctx == nil || input == nil || size <= 0 || size > maxTotalBytes ||
		os.Geteuid() == 0 || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return report, errors.New("bounded source and private nonroot parent required")
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || real != parent {
		return report, errors.New("unsafe layout parent")
	}
	before, err := os.Lstat(parent)
	if err != nil || privateStoreInfo(before) != nil {
		return report, errors.New("private layout parent required")
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return report, err
	}
	defer base.Close()
	anchored, err := base.Lstat(".")
	if err != nil || !os.SameFile(before, anchored) {
		return report, errors.New("layout parent changed")
	}
	offsets := map[string]int64{}
	raw, archive, err := verify(offsets)
	if err != nil {
		return report, err
	}
	manifest, err := parsePinnedManifest(raw, archive.ManifestDigest, archive.ManifestSize)
	if err != nil {
		return report, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return report, err
	}
	name := fmt.Sprintf("docker-layout-%x", nonce)
	if err = base.Mkdir(name, 0700); err != nil {
		return report, err
	}
	report.Directory = filepath.Join(parent, name)
	dir, err := base.Lstat(name)
	if err != nil || privateStoreInfo(dir) != nil {
		return report, errors.New("private layout directory unavailable")
	}
	root, err := base.OpenRoot(name)
	if err != nil {
		return report, err
	}
	defer root.Close()
	dirs := map[string]os.FileInfo{".": dir}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		p, err := os.Lstat(parent)
		if err != nil || !os.SameFile(before, p) || privateStoreInfo(p) != nil {
			return errors.New("layout parent changed")
		}
		for n, expected := range dirs {
			actual, err := root.Lstat(n)
			if err != nil || !os.SameFile(expected, actual) || privateStoreInfo(actual) != nil {
				return errors.New("layout directory changed")
			}
			named, err := os.Lstat(filepath.Join(report.Directory, n))
			if err != nil || !os.SameFile(expected, named) || privateStoreInfo(named) != nil {
				return errors.New("named layout directory changed")
			}
		}
		return nil
	}
	for _, n := range []string{"blobs", "blobs/sha256"} {
		if err = check(); err != nil {
			return report, err
		}
		if err = root.Mkdir(n, 0700); err != nil {
			return report, err
		}
		info, err := root.Lstat(n)
		if err != nil || privateStoreInfo(info) != nil {
			return report, errors.New("unsafe layout blob directory")
		}
		dirs[n] = info
	}
	write := func(n string, source io.Reader, pin string, length int64) error {
		if err := check(); err != nil {
			return err
		}
		f, err := root.OpenFile(n, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		h := sha256.New()
		count, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(&layerContextReader{ctx: ctx, reader: source}, length+1))
		if err == nil && (count != length || fmt.Sprintf("sha256:%x", h.Sum(nil)) != pin) {
			err = errors.New("layout copy digest or size mismatch")
		}
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		return check()
	}
	seen := map[string]ManifestDescriptor{}
	var copied int64
	put := func(d ManifestDescriptor, source io.Reader) error {
		if old, ok := seen[d.Digest]; ok {
			if old != d {
				return errors.New("conflicting archive blob identity")
			}
			return nil
		}
		if err := write("blobs/sha256/"+d.Digest[7:], source, d.Digest, d.Size); err != nil {
			return err
		}
		seen[d.Digest] = d
		copied += d.Size
		return nil
	}
	for _, d := range append([]ManifestDescriptor{manifest.Config}, manifest.Layers...) {
		offset, ok := offsets[d.Digest]
		if !ok || offset < 0 || offset > size || d.Size > size-offset {
			return report, errors.New("verified archive blob offset unavailable")
		}
		if err = put(d, io.NewSectionReader(input, offset, d.Size)); err != nil {
			return report, err
		}
	}
	md := ManifestDescriptor{MediaManifest, archive.ManifestDigest, archive.ManifestSize}
	if err = put(md, bytes.NewReader(raw)); err != nil {
		return report, err
	}
	index, err := json.Marshal(struct {
		SchemaVersion int                  `json:"schemaVersion"`
		MediaType     string               `json:"mediaType"`
		Manifests     []ManifestDescriptor `json:"manifests"`
	}{2, MediaIndex, []ManifestDescriptor{md}})
	if err != nil {
		return report, err
	}
	metadata := func(n string, b []byte) error {
		return write(n, bytes.NewReader(b), fmt.Sprintf("sha256:%x", sha256.Sum256(b)), int64(len(b)))
	}
	if err = metadata("oci-layout", []byte("{\"imageLayoutVersion\":\"1.0.0\"}")); err != nil {
		return report, err
	}
	for _, n := range []string{"blobs/sha256", "blobs"} {
		if err = exportSyncDir(root, n); err != nil {
			return report, err
		}
	}
	if err = metadata("index.json", index); err != nil {
		return report, err
	}
	if err = exportSyncDir(root, "."); err != nil {
		return report, err
	}
	if err = exportSyncDir(base, "."); err != nil {
		return report, err
	}
	verified, err := VerifyLayout(ctx, report.Directory)
	if err != nil || verified.ManifestCount != 1 || verified.VerifiedBlobs != len(seen) || verified.VerifiedBytes != copied {
		return report, errors.New("materialized layout verification failed")
	}
	reread, err := layoutBytes(root, "index.json", maxMetadataBytes)
	if err != nil || !bytes.Equal(index, reread) {
		return report, errors.New("materialized index changed")
	}
	if err = check(); err != nil {
		return report, err
	}
	report.IndexDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(index))
	report.VerifiedBlobs = len(seen)
	report.VerifiedBytes = copied
	report.DockerArchiveReport = archive
	return report, nil
}
