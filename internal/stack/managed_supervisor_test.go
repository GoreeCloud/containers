package stack

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func managedFixture() ManagedSupervisorAdmission {
	return ManagedSupervisorAdmission{Version: 1, Spec: "/private/spec.json", Admission: "/private/admission.json", AdmissionSHA256: testSupervisorPin, Store: "/private/store", Session: "/private/sessions/stack-exercise-1", ReceiptSHA256: testSupervisorPin, MappingStore: "/private/leases", CheckpointSHA256: testSupervisorPin, BootSHA256: testSupervisorPin, CgroupSHA256: testSupervisorPin, Threshold: 2, IntervalSeconds: 5, WindowSeconds: 30}
}
func TestManagedSupervisorAdmission(t *testing.T) {
	a := managedFixture()
	raw, _ := json.Marshal(a)
	if got, e := parseManagedSupervisor(raw, digestBytes(raw)); e != nil || got != a {
		t.Fatal(got, e)
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), append(raw, 10), []byte(strings.Replace(string(raw), "{", "{\x22version\x22:1,", 1)), []byte(strings.Replace(string(raw), "\x22version\x22:1", "\x22version\x22:2", 1))} {
		if _, e := parseManagedSupervisor(bad, digestBytes(bad)); e == nil {
			t.Fatal("invalid admission accepted")
		}
	}
	if _, e := parseManagedSupervisor(raw, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong pin")
	}
	a.Spec = "../spec"
	raw, _ = json.Marshal(a)
	if _, e := parseManagedSupervisor(raw, digestBytes(raw)); e == nil {
		t.Fatal("relative path")
	}
}
func TestManagedSupervisorBootAndCgroup(t *testing.T) {
	a := managedFixture()
	other := "sha256:" + strings.Repeat("b", 64)
	if e := checkManagedContext(a, testSupervisorPin, testSupervisorPin); e != nil {
		t.Fatal(e)
	}
	if e := checkManagedContext(a, other, testSupervisorPin); e == nil {
		t.Fatal("other boot")
	}
	if e := checkManagedContext(a, testSupervisorPin, other); e == nil {
		t.Fatal("other cgroup")
	}
}
func TestManagedSupervisorPrivateInput(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "service.json")
	raw, _ := json.Marshal(managedFixture())
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := loadManagedSupervisor(path, digestBytes(raw)); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := loadManagedSupervisor(path, digestBytes(raw)); e == nil {
		t.Fatal("public input")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(path, filepath.Join(dir, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := loadManagedSupervisor(filepath.Join(dir, "alias"), digestBytes(raw)); e == nil {
		t.Fatal("symlink")
	}
}
