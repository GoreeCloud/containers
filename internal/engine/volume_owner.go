package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/internal/bundle"
)

const fixturePayload = "goreecloud-oci-persistent-fixture\x00"

type ownerInput struct {
	Prepare                              bool
	Mode, HostUser                       string
	CallerUID, CallerGID, SubUID, SubGID uint32
	Device, Inode                        uint64
}

func delegatedVolumeMapping(s *bundle.Spec) (uint32, uint32, error) {
	if e := bundle.RequireDelegatedMapping(s); e != nil {
		return 0, 0, e
	}
	var u, g uint32
	for _, m := range s.Linux.UIDMappings {
		if m.ContainerID == 1000 {
			u = m.HostID
		}
	}
	for _, m := range s.Linux.GIDMappings {
		if m.ContainerID == 1000 {
			g = m.HostID
		}
	}
	if u < 65536 || g < 65536 {
		return 0, 0, errors.New("exact subordinate mapping required")
	}
	return u, g, nil
}

// The held directory descriptor identifies only the synthetic reserved leaf.
// No arbitrary ownership-changing path or recursive walk is accepted.
func volumeOwnerHandoff(ctx context.Context, dir *os.File, p ownerInput, pin string) error {
	if ctx == nil || os.Geteuid() == 0 || dir == nil {
		return errors.New("nonroot fixture handoff required")
	}
	tool, e := pinnedNamespaceTool("/usr/bin/unshare", pin)
	if e != nil {
		return e
	}
	defer tool.Close()
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return e
	}
	defer self.Close()
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "/proc/self/fd/5", "--map-root-user", "--map-users=1000:"+strconv.FormatUint(uint64(p.SubUID), 10)+":1", "--map-groups=1000:"+strconv.FormatUint(uint64(p.SubGID), 10)+":1", "--", "/proc/self/fd/4", "__volume-owner-child")
	cmd.ExtraFiles = []*os.File{dir, self, tool}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(raw)
	out := &boundedOutput{}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	if e = cmd.Run(); e != nil || out.truncated || string(out.data) != "owner-handoff-verified\n" {
		return errors.New("delegated fixture ownership handoff failed; retain intent")
	}
	return nil
}
func RunVolumeOwnerChild(in io.Reader, out io.Writer) error {
	raw, e := io.ReadAll(io.LimitReader(in, 2049))
	if e != nil || len(raw) > 2048 {
		return errors.New("invalid handoff input")
	}
	var p ownerInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.CallerUID == 0 || p.CallerGID == 0 || p.SubUID < 65536 || p.SubGID < 65536 || p.Device == 0 || p.Inode == 0 || (p.Mode != "rw" && p.Mode != "ro") || os.Geteuid() != 0 || os.Getegid() != 0 || !userNSPattern.MatchString(p.HostUser) {
		return errors.New("invalid handoff contract")
	}
	user, e := os.Readlink("/proc/self/ns/user")
	if e != nil || user == p.HostUser {
		return errors.New("private mapping required")
	}
	for _, m := range []struct {
		name        string
		caller, sub uint32
	}{{"uid_map", p.CallerUID, p.SubUID}, {"gid_map", p.CallerGID, p.SubGID}} {
		b, e := os.ReadFile("/proc/self/" + m.name)
		f := strings.Fields(string(b))
		if e != nil || len(f) != 6 || f[0] != "0" || f[1] != strconv.FormatUint(uint64(m.caller), 10) || f[2] != "1" || f[3] != "1000" || f[4] != strconv.FormatUint(uint64(m.sub), 10) || f[5] != "1" {
			return errors.New("exact handoff mapping required")
		}
	}
	// Close executable descriptors. The only retained writable authority
	// is the exact already-open synthetic directory and its fixed file.
	syscall.Close(4)
	syscall.Close(5)
	f := os.NewFile(3, "fixture-directory")
	if f == nil {
		return errors.New("directory descriptor unavailable")
	}
	defer f.Close()
	from, to := uint32(0), uint32(1000)
	if !p.Prepare {
		from, to = to, from
	}
	verify := func(i os.FileInfo, owner uint32, isDir bool) error {
		if i == nil || i.IsDir() != isDir || (!isDir && !i.Mode().IsRegular()) || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || i.Mode().Perm() != map[bool]os.FileMode{true: 0700, false: 0600}[isDir] {
			return errors.New("unexpected fixture object")
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != owner || st.Gid != owner || uint64(st.Dev) != p.Device || isDir && st.Ino != p.Inode || !isDir && st.Nlink != 1 {
			return errors.New("fixture owner or identity mismatch")
		}
		return nil
	}
	info, e := f.Stat()
	if e != nil || verify(info, from, true) != nil {
		return errors.New("exact directory descriptor required")
	}
	// Open via the held descriptor; the helper never accepts a path argument.
	root, e := os.OpenRoot("/proc/self/fd/3")
	if e != nil {
		return e
	}
	defer root.Close()
	ri, e := root.Stat(".")
	if e != nil || !os.SameFile(info, ri) {
		return errors.New("directory descriptor changed")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	entries, e := f.Readdirnames(2)
	if e != nil && e != io.EOF {
		return e
	}
	if p.Prepare && p.Mode == "rw" {
		if len(entries) != 0 {
			return errors.New("writable synthetic fixture must be empty")
		}
	} else {
		if len(entries) != 1 || entries[0] != "payload" {
			return errors.New("exact synthetic payload required")
		}
		file, e := root.OpenFile("payload", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer file.Close()
		i, e := file.Stat()
		if e != nil || verify(i, from, false) != nil {
			return errors.New("unsafe synthetic payload")
		}
		b, e := io.ReadAll(io.LimitReader(file, int64(len(fixturePayload)+1)))
		if e != nil || string(b) != fixturePayload {
			return errors.New("unexpected synthetic content")
		}
		now, e := root.Lstat("payload")
		if e != nil || !os.SameFile(i, now) {
			return errors.New("payload identity changed")
		}
		if e = file.Chown(int(to), int(to)); e != nil {
			return e
		}
		after, e := file.Stat()
		if e != nil || verify(after, to, false) != nil || !os.SameFile(i, after) {
			return errors.New("payload handoff unverified")
		}
		if e = file.Sync(); e != nil {
			return e
		}
	}
	if e = f.Chown(int(to), int(to)); e != nil {
		return e
	}
	after, e := f.Stat()
	if e != nil || verify(after, to, true) != nil || !os.SameFile(info, after) {
		return errors.New("directory handoff unverified")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	_, e = io.WriteString(out, "owner-handoff-verified\n")
	return e
}
func openFixtureVolume(path string) (*os.File, os.FileInfo, error) {
	if filepath.Base(path) != "fixture" {
		return nil, nil, errors.New("synthetic volume only")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, nil, e
	}
	i, e := f.Stat()
	if e != nil || privateStateInfo(i) != nil {
		f.Close()
		return nil, nil, errors.New("private fixture required")
	}
	now, e := os.Lstat(path)
	if e != nil || !os.SameFile(i, now) {
		f.Close()
		return nil, nil, errors.New("fixture identity changed")
	}
	return f, i, nil
}
