package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestQualificationScopeDeny(t *testing.T) {
	for _, args := range [][]string{
		{"oci", "create", "--experimental"}, {"oci", "start"}, {"oci", "delete"},
		{"oci", "state"}, {"stack", "start-local"}, {"stack", "rollback-partial-launch"},
		{"stack", "exercise"}, {"stack", "apply"}, {"stack", "run-managed-supervisor-local"},
		{"image", "import"}, {"image", "pull-stage"}, {"image", "prepare-bundle"},
		{"volume", "create"}, {"volume", "restore"}, {"volume", "recover-staged"},
		{"serve-local"}, {"serve-tls-preview"}, {"serve-catalog-tls-preview"}, {"application"},
		{"__relay-pair-child"}, {"__kernel-probe-child"}, {"__active-health-child"},
		{"relay-pair-preview"}, {"kernel-probe"}, {"unknown"}, {"stack"}, {"host"},
		{"image", "verify-extra"}, {"stack", "plan-extra"},
	} {
		if candidateAllowed(args) {
			t.Fatalf("unsupported command admitted: %q", args)
		}
		if restrictedCandidate {
			var out bytes.Buffer
			if err := runEntrypoint(args, &out); err == nil || out.Len() != 0 {
				t.Fatalf("unsupported entrypoint accepted: %q: %v", args, err)
			}
		}
	}
}

func TestQualificationHelpMatchesAllowlist(t *testing.T) {
	var out bytes.Buffer
	if err := candidateHelp(&out); err != nil {
		t.Fatal(err)
	}
	for _, name := range candidateCommands {
		if !candidateAllowed(strings.Fields(name)) || !strings.Contains(out.String(), "\n  "+name+"\n") {
			t.Fatalf("missing supported command: %s", name)
		}
	}
	if nativeQualification && !strings.Contains(out.String(), "GoreeCloud Containers "+version+" — bounded native qualification") {
		t.Fatal("native version mismatch")
	}
	if !strings.Contains(out.String(), "NOT Stable") {
		t.Fatal("missing qualification warning")
	}
	if restrictedCandidate {
		out.Reset()
		if err := runEntrypoint([]string{"version"}, &out); err != nil || strings.TrimSpace(out.String()) != version {
			t.Fatal(err, out.String())
		}
		if err := runEntrypoint([]string{"help", "oci"}, &out); !errors.Is(err, errCandidateScope) {
			t.Fatal("extra help arguments accepted", err)
		}
	}
}
