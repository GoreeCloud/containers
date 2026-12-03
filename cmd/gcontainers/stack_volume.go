package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/stack"
	"github.com/GoreeCloud/containers/internal/volume"
	"io"
	"os/exec"
	"path/filepath"
	"time"
)

func stackVolume(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "review-interrupted-volume-use" {
		if len(args) != 4 {
			return errors.New("usage: stack review-interrupted-volume-use STORE RUN USE_INTENT_SHA")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, e := volume.ReviewInterruptedUse(ctx, args[1], args[2], args[3])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}

	if len(args) > 0 && args[0] == "recover-volume-use" {
		if len(args) != 7 || args[6] != "--experimental" {
			return errors.New("usage: stack recover-volume-use STORE RUN USE_INTENT_SHA CLEANUP_SHA FINAL_SHA --experimental")
		}
		binary, e := exec.LookPath("runc")
		if e != nil {
			return e
		}
		binary, e = filepath.Abs(binary)
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		r, e := engine.RecoverVolumeExercise(ctx, args[1], args[2], args[3], args[4], args[5], binary)
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
		return e
	}

	if len(args) > 0 && args[0] == "exercise-volume-target" {
		if len(args) != 14 || args[13] != "--experimental" {
			return errors.New("usage: stack exercise-volume-target (see help)")
		}
		s, e := stack.Load(args[1])
		if e != nil {
			return e
		}
		if e = stack.VerifyVolumeTarget(s, args[2], args[3]); e != nil {
			return e
		}
		binary, e := exec.LookPath("runc")
		if e != nil {
			return e
		}
		binary, e = filepath.Abs(binary)
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		r, e := engine.RunReservedVolumeExercise(ctx, volume.UseContract{Store: args[4], VolumeID: args[5], ReservationSHA256: args[6], InstanceID: args[3], PlanSHA256: args[2], Target: args[7], Mode: args[8], FinalSHA256: args[9]}, args[10], args[11], args[12], binary)
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
		return e
	}

	if len(args) > 0 && args[0] == "checkpoint-volume-target" {
		if len(args) != 12 || args[11] != "--experimental" {
			return errors.New("usage: stack checkpoint-volume-target (see help)")
		}
		s, e := stack.Load(args[1])
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		r, e := stack.CheckpointVolumeTargetForPlan(ctx, s, args[2], args[3], args[4], args[5], args[6], args[7], args[8], args[9], args[10])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}
	if len(args) > 0 && (args[0] == "reserve-volume-target" || args[0] == "review-volume-target" || args[0] == "cancel-volume-target") {
		readOnly := args[0] == "review-volume-target"
		if readOnly && len(args) != 9 || !readOnly && (len(args) != 10 || args[9] != "--experimental") {
			return errors.New("usage: stack reserve/review/cancel-volume-target (see help)")
		}
		s, e := stack.Load(args[1])
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if args[0] == "reserve-volume-target" {
			r, e := stack.ReserveVolumeTargetForPlan(ctx, s, args[2], args[3], args[4], args[5], args[6], args[7], args[8])
			if e != nil {
				return e
			}
			return json.NewEncoder(out).Encode(r)
		}
		r, e := stack.ReviewVolumeTargetForPlan(ctx, s, args[2], args[3], args[4], args[5], args[6], args[7], args[8], !readOnly)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}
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
