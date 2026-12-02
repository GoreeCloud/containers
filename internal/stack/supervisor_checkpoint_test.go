package stack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSupervisorCheckpointPinnedRecovery(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := os.OpenRoot(p)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	cp := supervisorCheckpoint{1, "/private/stack-exercise-1", testSupervisorPin, testSupervisorPin, testSupervisorPin, "/private/leases", testSupervisorPin}
	pin, e := ensureSupervisorCheckpoint(r, cp, "", true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ensureSupervisorCheckpoint(r, cp, pin, false); e != nil {
		t.Fatal(e)
	}
	if _, e = ensureSupervisorCheckpoint(r, cp, "sha256:"+strings.Repeat("0", 64), false); e == nil {
		t.Fatal("wrong pin")
	}
	cp.BootSHA256 = "sha256:" + strings.Repeat("b", 64)
	if _, e = ensureSupervisorCheckpoint(r, cp, "", true); e == nil {
		t.Fatal("changed boot accepted")
	}
	if e = os.WriteFile(filepath.Join(p, supervisorCheckpointName), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ensureSupervisorCheckpoint(r, cp, "", true); e == nil {
		t.Fatal("partial checkpoint overwritten")
	}
}
