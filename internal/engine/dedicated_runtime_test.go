package engine

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestDedicatedRuntimeRejectsUnapprovedPath(t *testing.T) {
	for _, path := range []string{
		"/tmp/runc", "/usr/local/libexec/other/runc",
		"/usr/local/libexec/goreecloud-containers/crun",
		"/usr/local/libexec/goreecloud-containers/../goreecloud-containers/runc",
	} {
		if err := trustedDedicatedRuntime(path); err == nil {
			t.Fatalf("unapproved path accepted: %s", path)
		}
		if err := TrustedRuntimeBinary(path); err == nil {
			t.Fatalf("unapproved engine path accepted: %s", path)
		}
	}
}

func TestDedicatedRuntimeDigestAndSize(t *testing.T) {
	raw := "synthetic fixture"
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
	if err := verifyRuntimeBytes(strings.NewReader(raw), int64(len(raw)), pin); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data   string
		size   int64
		digest string
	}{
		{raw + "x", int64(len(raw)), pin}, {raw[:2], int64(len(raw)), pin},
		{raw, int64(len(raw)), strings.Repeat("0", 64)}, {raw, 0, pin},
		{raw, 33 << 20, pin}, {"altered fixture!!", int64(len(raw)), pin},
	} {
		if err := verifyRuntimeBytes(strings.NewReader(tc.data), tc.size, tc.digest); err == nil {
			t.Fatal("incorrect runtime bytes accepted")
		}
	}
}
