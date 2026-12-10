package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/GoreeCloud/containers/internal/ociimage"
	"github.com/GoreeCloud/containers/internal/regularinput"
)

func imageVerifyDockerArchive(args []string, out io.Writer) error {
	return imageDockerArchive(args, out, false)
}

func imageMaterializeDockerArchive(args []string, out io.Writer) error {
	if len(args) != 6 || args[5] != "--experimental" {
		return errors.New("usage: image materialize-docker-archive ABS_FILE ARCHIVE_SHA SIZE CONFIG_SHA PRIVATE_PARENT --experimental")
	}
	return imageDockerArchive(args, out, true)
}

func imageDockerArchive(args []string, out io.Writer, materialize bool) error {
	if (!materialize && len(args) != 4) || (materialize && len(args) != 6) {
		return errors.New("usage: image verify-docker-archive ABS_FILE ARCHIVE_SHA SIZE CONFIG_SHA")
	}
	return withArchiveSource(args[0], args[2], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		if materialize {
			return ociimage.MaterializeDockerLayout(ctx, f, args[1], size, args[3], args[4])
		}
		_, report, err := ociimage.VerifyDockerSaveArchive(ctx, f, args[1], size, args[3])
		return report, err
	})
}

func imageVerifyOCIArchive(args []string, out io.Writer) error {
	whiteouts := len(args) == 7 && args[6] == "--whiteouts"
	if len(args) != 6 && !whiteouts {
		return errors.New("usage: image verify-oci-archive ABS_FILE ARCHIVE_SHA SIZE INDEX_SHA MANIFEST_SHA ARCH [--whiteouts]")
	}
	return withArchiveSource(args[0], args[2], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		_, report, err := ociimage.VerifyOCIArchiveWithWhiteouts(ctx, f, args[1], size, args[3], args[4], args[5], whiteouts)
		return report, err
	})
}

func imageMaterializeOCIArchive(args []string, out io.Writer) error {
	whiteouts := len(args) == 9 && args[7] == "--whiteouts" && args[8] == "--experimental"
	if (len(args) != 8 || args[7] != "--experimental") && !whiteouts {
		return errors.New("usage: image materialize-oci-archive ABS_FILE ARCHIVE_SHA SIZE INDEX_SHA MANIFEST_SHA ARCH PRIVATE_PARENT [--whiteouts] --experimental")
	}
	return withArchiveSource(args[0], args[2], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		return ociimage.MaterializeOCIArchiveLayoutWithWhiteouts(ctx, f, args[1], size, args[3], args[4], args[5], args[6], whiteouts)
	})
}

func imageStageDockerArchiveGraph(args []string, out io.Writer) error {
	if len(args) != 6 || args[5] != "--experimental" {
		return errors.New("usage: image stage-docker-archive-graph ABS_FILE ARCHIVE_SHA SIZE CONFIG_SHA PRIVATE_PARENT --experimental")
	}
	return withArchiveSource(args[0], args[2], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		return ociimage.StageDockerArchiveGraphDisk(ctx, f, args[1], size, args[3], args[4])
	})
}

func imageStageOCIArchiveGraph(args []string, out io.Writer) error {
	if len(args) != 8 || args[7] != "--experimental" {
		return errors.New("usage: image stage-oci-archive-graph ABS_FILE ARCHIVE_SHA SIZE INDEX_SHA MANIFEST_SHA ARCH PRIVATE_PARENT --experimental")
	}
	return withArchiveSource(args[0], args[2], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		return ociimage.StageOCIArchiveGraphDisk(ctx, f, args[1], size, args[3], args[4], args[5], args[6])
	})
}

func withArchiveSource(source, sizeArg string, out io.Writer, operation func(context.Context, *os.File, int64) (any, error)) error {
	size, err := strconv.ParseInt(sizeArg, 10, 64)
	if err != nil || size <= 0 || size > 1<<30 || strconv.FormatInt(size, 10) != sizeArg {
		return errors.New("canonical bounded archive size required")
	}
	if !filepath.IsAbs(source) || filepath.Clean(source) != source {
		return errors.New("clean absolute archive filename required")
	}
	parent, name := filepath.Dir(source), filepath.Base(source)
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || real != parent {
		return errors.New("unsafe archive parent")
	}
	beforeParent, err := os.Lstat(parent)
	if err != nil || !beforeParent.IsDir() {
		return errors.New("archive parent unavailable")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return errors.New("archive parent unavailable")
	}
	defer root.Close()
	anchored, err := root.Stat(".")
	if err != nil || !os.SameFile(beforeParent, anchored) {
		return errors.New("archive parent changed")
	}
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() != size {
		return errors.New("bounded regular archive required")
	}
	f, err := regularinput.Open(root, name, before)
	if err != nil {
		return errors.New("archive opening refused")
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	report, err := operation(ctx, f, size)
	if err != nil {
		return err
	}
	fd, err := f.Stat()
	if err != nil || !regularinput.SameRevision(before, fd) {
		return errors.New("archive changed")
	}
	named, err := root.Lstat(name)
	if err != nil || !regularinput.SameRevision(before, named) {
		return errors.New("archive path changed")
	}
	namedParent, err := os.Lstat(parent)
	if err != nil || !os.SameFile(beforeParent, namedParent) || !namedParent.IsDir() {
		return errors.New("archive parent changed")
	}
	current, err := os.Lstat(source)
	if err != nil || !regularinput.SameRevision(before, current) {
		return errors.New("named archive changed")
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
