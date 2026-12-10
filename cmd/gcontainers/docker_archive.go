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
	if len(args) != 4 {
		return errors.New("usage: image verify-docker-archive ABS_FILE ARCHIVE_SHA SIZE CONFIG_SHA")
	}
	size, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil || size <= 0 || size > 1<<30 || strconv.FormatInt(size, 10) != args[2] {
		return errors.New("canonical bounded archive size required")
	}
	source := args[0]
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
	_, report, err := ociimage.VerifyDockerSaveArchive(ctx, f, args[1], size, args[3])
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
