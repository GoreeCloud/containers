package lifecycle

import (
	"context"
	"path/filepath"
	"sort"
	"strings"

	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/GoreeCloud/containers/internet"
	"github.com/GoreeCloud/containers/network"
)

// What an ordinary program running as root in a container needs. Unlike the
// usual default this leaves out raw sockets, device nodes and audit writes.
var capabilities = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT",
}

// spec turns a plan into the exact settings runc applies.
func spec(ctx context.Context, p Plan, source func(volume string) string, etc, attacher, out string) (*oci.Spec, error) {
	w := p.Workload
	s, err := oci.GenerateSpecWithPlatform(ctx, nil, "linux/amd64", &containers.Container{ID: w.Name},
		oci.WithDefaultUnixDevices)
	if err != nil {
		return nil, err
	}
	s.Hostname = w.Name
	s.Root.Readonly = !w.WritableRoot
	s.Process.Args = p.Process
	s.Process.Env = environment(p.config.Env, w.Env)
	if s.Process.Cwd = w.WorkingDir; s.Process.Cwd == "" {
		if s.Process.Cwd = p.config.WorkingDir; s.Process.Cwd == "" {
			s.Process.Cwd = "/"
		}
	}
	s.Process.User = specs.User{UID: p.uid, GID: p.gid, AdditionalGids: []uint32{p.gid}}
	s.Process.NoNewPrivileges = true
	s.Process.Capabilities = &specs.LinuxCapabilities{Bounding: capabilities, Permitted: capabilities, Effective: capabilities}
	s.Linux.CgroupsPath = "/containers/" + w.Name
	// containerd's default leaves this one shared.
	s.Linux.Namespaces = append(s.Linux.Namespaces, specs.LinuxNamespace{Type: specs.CgroupNamespace})

	memory, pids, noSwap := w.MemoryBytes, w.Pids, w.MemoryBytes
	s.Linux.Resources.Memory = &specs.LinuxMemory{Limit: &memory, Swap: &noSwap}
	s.Linux.Resources.Pids = &specs.LinuxPids{Limit: &pids}
	if w.MilliCPU > 0 {
		period := uint64(100000)
		quota := w.MilliCPU * int64(period) / 1000
		s.Linux.Resources.CPU = &specs.LinuxCPU{Period: &period, Quota: &quota}
	}
	s.Mounts = append(s.Mounts, specs.Mount{
		Destination: "/tmp", Type: "tmpfs", Source: "tmpfs",
		Options: []string{"nosuid", "nodev", "mode=1777", "size=64m"},
	})
	for _, v := range w.Volumes {
		access := "rw"
		if v.ReadOnly {
			access = "ro"
		}
		s.Mounts = append(s.Mounts, specs.Mount{
			Destination: v.Path, Type: "bind", Source: source(v.Name),
			Options: []string{"bind", "nosuid", "nodev", "private", access},
		})
	}
	for _, f := range etcFiles(w) {
		s.Mounts = append(s.Mounts, specs.Mount{
			Destination: "/etc/" + f, Type: "bind", Source: filepath.Join(etc, f),
			Options: []string{"bind", "nosuid", "nodev", "noexec", "private", "ro"},
		})
	}
	s.Annotations = map[string]string{}
	if w.Networked() {
		s.Annotations[network.Annotation] = p.address.String()
	}
	if w.Internet {
		s.Annotations[internet.Annotation] = "yes"
	}
	if len(s.Annotations) > 0 {
		limit := 15
		s.Hooks = &specs.Hooks{CreateRuntime: []specs.Hook{{Path: attacher, Args: []string{attacher, out}, Timeout: &limit}}}
	}
	s.Linux.Seccomp = seccomp.DefaultProfile(s) // depends on the capabilities above
	return s, nil
}

func environment(image []string, set map[string]string) []string {
	merged := map[string]string{"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	for _, e := range image {
		if k, v, ok := strings.Cut(e, "="); ok && k != "" {
			merged[k] = v
		}
	}
	for k, v := range set {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}
