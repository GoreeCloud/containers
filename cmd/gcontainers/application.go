package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/GoreeCloud/containers/internal/stack"
)

func application(args []string, out io.Writer) error {
	if len(args) == 3 && args[0] == "review-grant" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, e := stack.ReviewCatalogGrantEvidence(ctx, args[1], args[2])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}

	if len(args) == 3 && args[0] == "catalog" {
		r, e := stack.ListCatalog(args[1], args[2])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}
	if len(args) == 4 && (args[0] == "install-plan" || args[0] == "uninstall-plan") {
		action := "install"
		if args[0] == "uninstall-plan" {
			action = "uninstall"
		}
		r, e := stack.PlanApplication(args[1], args[2], args[3], action)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	}
	if len(args) != 11 || args[10] != "--experimental" || (args[0] != "install-local" && args[0] != "uninstall-local") {
		return errors.New("usage: application (see help)")
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var r any
	if args[0] == "install-local" {
		r, e = stack.InstallCatalogLocal(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], bin, args[9])
	} else {
		r, e = stack.UninstallCatalogLocal(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], bin, args[9])
	}
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return err
	}
	return e
}
