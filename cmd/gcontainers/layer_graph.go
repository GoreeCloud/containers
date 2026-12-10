package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/GoreeCloud/containers/internal/ociimage"
)

func imageVerifyLayerGraph(args []string, out io.Writer) error {
	if len(args) == 0 || len(args)%5 != 0 || len(args)/5 > 8 {
		return errors.New("usage: image verify-layer-graph ABS_FILE tar|tar+gzip SHA SIZE DIFFID [additional five-argument layer groups]")
	}
	layers := make([]ociimage.LayerInput, len(args)/5)
	for i := range layers {
		switch args[5*i+1] {
		case "tar":
			layers[i].Media = ociimage.MediaLayer
		case "tar+gzip":
			layers[i].Media = ociimage.MediaLayerGzip
		default:
			return errors.New("unsupported graph layer media")
		}
		layers[i].Digest = args[5*i+2]
		layers[i].DiffID = args[5*i+4]
	}
	var report ociimage.LayerGraphReport
	// Nest bounded source scopes, keeping every descriptor open until the
	// graph has completed. Suppress inner output and publish only after
	// every source's existing revision and path checks succeed.
	var open func(context.Context, int) error
	open = func(ctx context.Context, i int) error {
		if i == len(layers) {
			var err error
			report, err = ociimage.VerifyLayerGraph(ctx, layers)
			return err
		}
		return withArchiveSource(args[5*i], args[5*i+3], io.Discard, func(local context.Context, f *os.File, size int64) (any, error) {
			if ctx == nil {
				ctx = local
			}
			layers[i].Reader = f
			layers[i].Size = size
			return nil, open(ctx, i+1)
		})
	}
	if err := open(nil, 0); err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
