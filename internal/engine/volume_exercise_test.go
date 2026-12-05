package engine

import (
	"strings"
	"testing"
)

func TestReservedMountObservation(t *testing.T) {
	base := "1 2 0:1 / / ro - ext4 /dev/test rw\n3 1 0:2 /source /data/fixture rw,nosuid,nodev,noexec - ext4 /dev/test rw\n"
	if e := checkVolumeMountInfo(base, "/data/fixture", "rw"); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{strings.Replace(base, "rw,nosuid,nodev,noexec", "rw,nosuid,nodev", 1), strings.Replace(base, "/ / ro", "/ / rw", 1), strings.Replace(base, " - ext4 /dev/test rw\n3", " - ext4 /dev/test rw\n3", 1) + "4 3 0:3 / /data/fixture/sub rw - tmpfs tmpfs rw\n", base + "4 1 0:2 /source /data/fixture rw,nosuid,nodev,noexec - ext4 /dev/test rw\n", strings.Replace(base, "noexec -", "noexec shared:3 -", 1)} {
		if e := checkVolumeMountInfo(v, "/data/fixture", "rw"); e == nil {
			t.Fatal("unsafe mount observation")
		}
	}
	if e := checkVolumeMountInfo(base, "/data/fixture", "ro"); e == nil {
		t.Fatal("wrong mode")
	}
}

func TestReservedMountObservationAmbiguity(t *testing.T) {
	base := "1 2 0:1 / / ro - ext4 /dev/test rw\n3 1 0:2 /source /data/fixture rw,nosuid,nodev,noexec - ext4 /dev/test rw\n"
	cases := map[string]string{
		"duplicate mount ID":   strings.Replace(base, "\n3 1", "\n1 1", 1),
		"invalid mount ID":     strings.Replace(base, "\n3 1", "\n0 1", 1),
		"invalid parent ID":    strings.Replace(base, "\n3 1", "\n3 x", 1),
		"invalid device":       strings.Replace(base, "0:2", "0:x", 1),
		"trailing field":       strings.TrimSpace(base) + " extra\n",
		"duplicate flag":       strings.Replace(base, "nosuid,nodev", "nosuid,nosuid,nodev", 1),
		"empty flag":           strings.Replace(base, "nosuid,nodev", "nosuid,,nodev", 1),
		"propagate from":       strings.Replace(base, "noexec -", "noexec propagate_from:3 -", 1),
		"unknown propagation":  strings.Replace(base, "noexec -", "noexec unknown:3 -", 1),
		"noncanonical target":  strings.Replace(base, "/data/fixture", "/data/./fixture", 1),
		"unknown escape":       strings.Replace(base, "/data/fixture", "/data/fixture\\057sub", 1),
		"truncated escape":     strings.Replace(base, "/source", "/source\\04", 1),
		"escaped nested mount": base + "4 3 0:3 / /data/fixture/sub\\040dir rw - tmpfs tmpfs rw\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if e := checkVolumeMountInfo(raw, "/data/fixture", "rw"); e == nil {
				t.Fatal("ambiguous mount observation accepted")
			}
		})
	}
	// A valid kernel escape in a source root or unrelated mountpoint does not
	// identify the mounted source and does not make the record ambiguous.
	valid := strings.Replace(base, "/source ", "/source\\040dir ", 1)
	valid += "4 1 0:3 / /else\\134where rw - tmpfs tmpfs rw\n"
	if e := checkVolumeMountInfo(valid, "/data/fixture", "rw"); e != nil {
		t.Fatal(e)
	}
	if e := checkVolumeMountInfo(base, "/data/./fixture", "rw"); e == nil {
		t.Fatal("noncanonical requested target accepted")
	}
}
