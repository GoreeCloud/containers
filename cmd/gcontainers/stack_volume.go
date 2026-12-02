package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/stack"
	"io"
	"time"
)

func stackVolume(args []string, out io.Writer) error {
	if (len(args) != 8 || args[0] != "reserve-volume") && (len(args) != 9 || args[0] != "export-volume") {
		return errors.New("usage: stack reserve-volume or export-volume (see help)")
	}
	if args[len(args)-1] != "--experimental" {
		return errors.New("explicit experimental flag required")
	}
	s, e := stack.Load(args[1])
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if args[0] == "reserve-volume" {
		r, e := stack.ReserveVolumeForPlan(ctx, s, args[2], args[3], args[4], args[5], args[6])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}
	r, e := stack.ExportVolumeForPlan(ctx, s, args[2], args[3], args[4], args[5], args[6], args[7])
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(r)
}
