package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// This qualification profile is deliberately narrower than the preview.
// Adding a new preview command does not automatically admit it here.
// An explicit compile-time selection, never an environment variable,
// determines whether the public entrypoint applies this gate.
var candidateCommands = []string{
	"doctor",
	"host inspect",
	"host helpers",
	"host delegation",
	"validate",
	"preflight",
	"image audit",
	"image verify",
	"image verify-layer",
	"image select-index",
	"oci pending",
	"oci pending-summary",
	"volume inspect",
	"volume count",
	"volume fingerprint",
	"volume fingerprint-set",
	"volume verify-backup",
	"stack validate",
	"stack plan",
	"stack instance-plan",
	"stack shutdown-plan",
	"stack restart-plan",
	"stack capacity",
	"stack transition-capacity",
	"stack diff",
	"stack impact",
	"stack revision-check",
	"stack preflight",
}

var errCandidateScope = errors.New("command is outside the restricted qualification profile")

func candidateHelp(out io.Writer) error {
	_, err := fmt.Fprintf(out, "GoreeCloud Containers %s — restricted qualification profile\n"+
		"Owner-local Linux amd64 inspection and offline planning only.\n"+
		"NOT Stable. No container execution, data mutation, network service or deployment authorization.\n"+
		"Commands: help, version\n  %s\n", version, strings.Join(candidateCommands, "\n  "))
	return err
}

func candidateAllowed(args []string) bool {
	for _, name := range candidateCommands {
		parts := strings.Split(name, " ")
		if len(args) < len(parts) {
			continue
		}
		match := true
		for i, part := range parts {
			if args[i] != part {
				match = false
			}
		}
		if match {
			return true
		}
	}
	return false
}

func runEntrypoint(args []string, out io.Writer) error {
	if !restrictedCandidate {
		return run(args, out)
	}
	if len(args) == 0 {
		return candidateHelp(out)
	}
	switch args[0] {
	case "help", "--help", "-h":
		if len(args) != 1 {
			return errCandidateScope
		}
		return candidateHelp(out)
	case "version", "--version", "-v":
		if len(args) != 1 {
			return errCandidateScope
		}
		return run(args, out)
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 {
		return errors.New("restricted qualification requires unprivileged Linux amd64")
	}
	if !candidateAllowed(args) {
		return errCandidateScope
	}
	return run(args, out)
}
