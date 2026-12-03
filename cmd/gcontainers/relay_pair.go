package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func relayPair(args []string, out io.Writer) error {
	if len(args) != 6 || args[5] != "--experimental" {
		return errors.New("usage: relay-pair-preview SOURCE_ID SOURCE_BUNDLE TARGET_ID TARGET_BUNDLE HELPER_SHA --experimental")
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	parent := filepath.Dir(base)
	if filepath.Base(base) != "runtime" || filepath.Dir(parent) != "/tmp" || !strings.HasPrefix(filepath.Base(parent), "gcontainers-smoke.") || filepath.Dir(args[1]) != parent || filepath.Dir(args[3]) != parent {
		return errors.New("dedicated fixture workspace required")
	}
	for _, p := range []string{base, parent, args[1], args[3]} {
		real, e := filepath.EvalSymlinks(p)
		if e != nil || real != p {
			return errors.New("exact fixture paths required")
		}
	}
	if args[0] != "gc-pair-client" || args[2] != "gc-pair-server" || args[1] != filepath.Join(parent, "client") || args[3] != filepath.Join(parent, "bundle") {
		return errors.New("fixed synthetic pair required")
	}
	for _, p := range []string{parent, base, args[1], args[3]} {
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("private fixture directory required")
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return errors.New("fixture owner mismatch")
		}
	}
	state, e := engine.PrepareStateRoot(base)
	if e != nil {
		return e
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		return e
	}
	rt, e := engine.New(bin, state, nil)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inv, e := rt.Inventory(ctx)
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != 2 {
		return errors.New("exact two guest inventory required")
	}
	a, e := rt.CaptureBinding(ctx, args[0], args[1])
	if e != nil {
		return e
	}
	b, e := rt.CaptureBinding(ctx, args[2], args[3])
	if e != nil {
		return e
	}
	r, e := rt.RelayPairPreview(ctx, a, b, args[4])
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(r)
}
