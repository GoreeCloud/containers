package localapi

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// hostResources is intentionally aggregate. Memory is the Linux host or VM
// observation, CPU count is available to this process, and storage describes
// the filesystem containing the private runtime root, not container usage.
type hostResources struct {
	ReadOnly                        bool   `json:"readOnly"`
	LogicalCPUCount                 int    `json:"logicalCPUCount"`
	MemoryTotalBytes                uint64 `json:"memoryTotalBytes"`
	MemoryAvailableBytes            uint64 `json:"memoryAvailableBytes"`
	RuntimeFilesystemTotalBytes     uint64 `json:"runtimeFilesystemTotalBytes"`
	RuntimeFilesystemAvailableBytes uint64 `json:"runtimeFilesystemAvailableBytes"`
	AtomicSnapshot                  bool   `json:"atomicSnapshot"`
	IdentityIntegrationVerified     bool   `json:"identityIntegrationVerified"`
	DeploymentAuthorized            bool   `json:"deploymentAuthorized"`
}

const maxResourceBytes uint64 = 1 << 50 // below exact browser integer limit
func (r hostResources) valid() bool {
	return r.ReadOnly && !r.AtomicSnapshot && !r.IdentityIntegrationVerified && !r.DeploymentAuthorized && r.LogicalCPUCount >= 1 && r.LogicalCPUCount <= 65536 && r.MemoryTotalBytes > 0 && r.MemoryTotalBytes <= maxResourceBytes && r.MemoryAvailableBytes <= r.MemoryTotalBytes && r.RuntimeFilesystemTotalBytes > 0 && r.RuntimeFilesystemTotalBytes <= maxResourceBytes && r.RuntimeFilesystemAvailableBytes <= r.RuntimeFilesystemTotalBytes
}
func parseMemoryInfo(raw string) (uint64, uint64, error) {
	var total, available uint64
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "MemTotal:" && f[0] != "MemAvailable:" {
			continue
		}
		if seen[f[0]] || len(f) != 3 || f[2] != "kB" {
			return 0, 0, errors.New("ambiguous memory observation")
		}
		n, e := strconv.ParseUint(f[1], 10, 64)
		if e != nil || n > maxResourceBytes/1024 {
			return 0, 0, errors.New("invalid memory count")
		}
		seen[f[0]] = true
		if f[0] == "MemTotal:" {
			total = n * 1024
		} else {
			available = n * 1024
		}
	}
	if !seen["MemTotal:"] || !seen["MemAvailable:"] || total == 0 || available > total {
		return 0, 0, errors.New("memory observation unavailable")
	}
	return total, available, nil
}
func observeHostResources(ctx context.Context, stateRoot string) (hostResources, error) {
	r := hostResources{ReadOnly: true}
	if ctx == nil {
		return r, errors.New("context required")
	}
	if e := ctx.Err(); e != nil {
		return r, e
	}
	f, e := os.Open("/proc/meminfo")
	if e != nil {
		return r, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	ce := f.Close()
	if e != nil || ce != nil || len(raw) > 65536 {
		return r, errors.New("bounded memory observation unavailable")
	}
	r.MemoryTotalBytes, r.MemoryAvailableBytes, e = parseMemoryInfo(string(raw))
	if e != nil {
		return r, e
	}
	root, e := os.OpenRoot(stateRoot)
	if e != nil {
		return r, e
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return r, e
	}
	defer dir.Close()
	before, e := dir.Stat()
	if e != nil {
		return r, e
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.IsDir() || before.Mode().Perm() != 0700 || st.Uid != uint32(os.Geteuid()) {
		return r, errors.New("private runtime root required")
	}
	var fs syscall.Statfs_t
	if e = syscall.Fstatfs(int(dir.Fd()), &fs); e != nil {
		return r, e
	}
	if fs.Bsize <= 0 || fs.Blocks == 0 || fs.Bavail > fs.Blocks || fs.Blocks > maxResourceBytes/uint64(fs.Bsize) {
		return r, errors.New("invalid filesystem observation")
	}
	r.RuntimeFilesystemTotalBytes = fs.Blocks * uint64(fs.Bsize)
	r.RuntimeFilesystemAvailableBytes = fs.Bavail * uint64(fs.Bsize)
	after, e := os.Lstat(stateRoot)
	if e != nil || !os.SameFile(before, after) {
		return r, errors.New("runtime root changed")
	}
	r.LogicalCPUCount = runtime.NumCPU()
	if !r.valid() {
		return r, errors.New("invalid resource observation")
	}
	return r, ctx.Err()
}
