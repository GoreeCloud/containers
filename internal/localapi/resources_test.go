package localapi

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestHostMemoryParsing(t *testing.T) {
	a, b, e := parseMemoryInfo("MemTotal: 100 kB\nMemAvailable: 30 kB\n")
	if e != nil || a != 102400 || b != 30720 {
		t.Fatal(a, b, e)
	}
	for _, bad := range []string{"", "MemTotal: 100 kB\nMemAvailable: 101 kB", "MemTotal: 100 kB\nMemTotal: 100 kB\nMemAvailable: 30 kB", "MemTotal: 100 MB\nMemAvailable: 30 kB"} {
		if _, _, e = parseMemoryInfo(bad); e == nil {
			t.Fatal("invalid memory observation")
		}
	}
}
func TestHostResourcesActualAndSchema(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot fixture")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := observeHostResources(context.Background(), dir)
	if e != nil || !r.valid() {
		t.Fatal(r, e)
	}
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = validateResponse(raw, "host-resources", 200); e != nil {
		t.Fatal(e)
	}
	if _, e = validateResponse([]byte(strings.Replace(string(raw), "\"deploymentAuthorized\":false", "\"deploymentAuthorized\":true", 1)), "host-resources", 200); e == nil {
		t.Fatal("unsafe response accepted")
	}
	if _, e = validateResponse(raw, "host-resources", 409); e == nil {
		t.Fatal("unexpected status accepted")
	}
}
