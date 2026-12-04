package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/stack"
	"io"
	"os/exec"
	"path/filepath"
	"time"
)

func sessionAudit(args []string, out io.Writer) error {
	if len(args) != 4 {
		return errors.New("usage: stack audit-session SPEC ADMISSION ADMISSION_SHA SESSION")
	}
	s, e := stack.Load(args[0])
	if e != nil {
		return e
	}
	b, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	b, e = filepath.Abs(b)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, e := stack.AuditSession(ctx, s, args[1], args[2], args[3], b)
	if e != nil {
		return e
	}
	if e = json.NewEncoder(out).Encode(r); e != nil {
		return e
	}
	if r.RecoveryReviewRequired {
		return errors.New("session recovery review required")
	}
	return nil
}

func partialLaunchReview(action string, args []string, out io.Writer) error {
	apply := action == "rollback-partial-launch"
	if apply {
		if len(args) < 7 || args[len(args)-1] != "--experimental" {
			return errors.New("explicit experimental rollback required")
		}
		args = args[:len(args)-1]
	}
	if len(args) < 6 || len(args) > 9 {
		return errors.New("usage: stack review-partial-launch SPEC ADMISSION ADMISSION_SHA SESSION PRELAUNCH_SHA WAVE_SHA [WAVE_SHA...]")
	}
	s, e := stack.Load(args[0])
	if e != nil {
		return e
	}
	b, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	b, e = filepath.Abs(b)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	operation := stack.ReviewPartialLaunch
	if apply {
		operation = stack.RollbackPartialLaunch
	}
	r, e := operation(ctx, s, args[1], args[2], args[3], b, args[4], args[5:])
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(r)
}
