package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/GoreeCloud/containers/internal/ociimage"
)

func imageLayerLinks(args []string, out io.Writer, stage bool) error {
	if (!stage && len(args) != 5) ||
		(stage && (len(args) != 7 || args[6] != "--experimental")) {
		return errors.New("usage: image verify-layer-links ABS_FILE tar|tar+gzip SHA SIZE DIFFID; image stage-layer-links ABS_FILE tar|tar+gzip SHA SIZE DIFFID PRIVATE_PARENT --experimental")
	}
	var media string
	switch args[1] {
	case "tar":
		media = ociimage.MediaLayer
	case "tar+gzip":
		media = ociimage.MediaLayerGzip
	default:
		return errors.New("unsupported layer media")
	}
	return withArchiveSource(args[0], args[3], out, func(ctx context.Context, f *os.File, size int64) (any, error) {
		if stage {
			return ociimage.StageLayerWithLinks(ctx, ociimage.LayerInput{
				Reader: f, Media: media, Digest: args[2], Size: size, DiffID: args[4],
			}, args[5])
		}
		return ociimage.VerifyLayerWithLinks(ctx, f, media, args[2], size, args[4])
	})
}
