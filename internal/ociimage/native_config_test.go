package ociimage

import (
	"strings"
	"testing"
)

func TestNativeConfigOfflineAllowlist(t *testing.T) {
	good := `{"process":{},"root":{"readonly":true},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["execve","read","write","openat"],"action":"SCMP_ACT_ALLOW"}]}}}`
	if err := reviewNativeConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"socket", "socketpair", "connect", "bind", "accept4", "io_uring_enter", "clone", "fork", "unlink", "mount", "sendmsg", "ioctl"} {
		bad := strings.Replace(good, "\"openat\"", "\"openat\",\""+n+"\"", 1)
		if reviewNativeConfig([]byte(bad)) == nil {
			t.Fatal("accepted", n)
		}
	}
	for _, bad := range []string{
		strings.Replace(good, "SCMP_ACT_ERRNO", "SCMP_ACT_ALLOW", 1),
		strings.Replace(good, "\"SCMP_ARCH_X86_64\"", "\"SCMP_ARCH_X86_64\",\"SCMP_ARCH_X86\"", 1),
		strings.Replace(good, "\"readonly\":true", "\"readonly\":true,\"Readonly\":false", 1),
		strings.Replace(good, "\"action\":\"SCMP_ACT_ALLOW\"", "\"action\":\"SCMP_ACT_ALLOW\",\"args\":[]", 1),
		strings.Replace(good, "\"process\":{}", "\"process\":{},\"mounts\":[{\"type\":\"bind\"}]", 1),
		good + " {}",
	} {
		if reviewNativeConfig([]byte(bad)) == nil {
			t.Fatal("accepted", bad)
		}
	}
}
