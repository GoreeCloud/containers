package bundle

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReservedVolumeAdmissionDoesNotChangeDefault(t *testing.T) {
	dir := setup(t, safeSpec)
	for _, p := range []string{"data", "data/fixture"} {
		if e := os.Mkdir(filepath.Join(dir, "rootfs", p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	s, e := Load(dir)
	if e != nil {
		t.Fatal(e)
	}
	m := Mount{Destination: "/data/fixture", Type: "bind", Source: "/private/volumes/fixture", Options: []string{"bind", "nosuid", "nodev", "noexec", "rw"}}
	s.Mounts = []Mount{m}
	raw, _ := json.Marshal(s)
	pin := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	if e = os.WriteFile(filepath.Join(dir, "config.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(dir); e == nil {
		t.Fatal("ordinary mount accepted")
	}
	if _, e = LoadReservedVolume(dir, m, pin); e != nil {
		t.Fatal(e)
	}
	bad := m
	bad.Source = "/other/fixture"
	if _, e = LoadReservedVolume(dir, bad, pin); e == nil {
		t.Fatal("changed source accepted")
	}
	if e = os.WriteFile(filepath.Join(dir, "rootfs/data/fixture/hidden"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadReservedVolume(dir, m, pin); e == nil {
		t.Fatal("nonempty target accepted")
	}
}
