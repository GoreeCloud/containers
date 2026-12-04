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
