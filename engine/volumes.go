package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/volume"
)

// CmdVolume is the step that works on the files of a volume. Containers
// write them under IDs that only exist in the person's reserved range, so
// this step runs where those IDs are mapped, with no network, and ends when
// its one task is done.
const CmdVolume = "engine-volume"

// Volumes are the volumes of one person's engine.
type Volumes struct{ paths Paths }

func (p Paths) Volumes() Volumes      { return Volumes{p} }
func (p Paths) volumes() volume.Store { return volume.Store{Dir: filepath.Join(p.Data, "volumes")} }

// Dir holds every volume.
func (v Volumes) Dir() string { return v.paths.volumes().Dir }

// Source is the directory that a container is given.
func (v Volumes) Source(name string) string { return v.paths.volumes().Data(name) }

// Read returns what a volume records, or an os.ErrNotExist error.
func (v Volumes) Read(name string) (volume.Meta, error) { return v.paths.volumes().Read(name) }

// List names every volume.
func (v Volumes) List() ([]string, error) { return v.paths.volumes().List() }

// Owner is the user a volume belongs to, as containers see it.
func (v Volumes) Owner(name string) (uint32, error) {
	info, err := os.Lstat(v.Source(name))
	if err != nil {
		return 0, err
	}
	uid := int(info.Sys().(*syscall.Stat_t).Uid)
	if uid == os.Getuid() {
		return 0, nil
	}
	start, count, err := host().subRange("/etc/subuid")
	if err != nil {
		return 0, err
	}
	if uid < start || uid >= start+count {
		return 0, fmt.Errorf("volume %s belongs to a user outside your reserved range", name)
	}
	return uint32(uid - start + 1), nil
}

func (v Volumes) Create(ctx context.Context, name string, uid, gid uint32) error {
	_, err := v.mapped(ctx, nil, nil, "create", name, strconv.Itoa(int(uid)), strconv.Itoa(int(gid)))
	return err
}

func (v Volumes) Remove(ctx context.Context, name string) error {
	_, err := v.mapped(ctx, nil, nil, "remove", name)
	return err
}

// Backup writes a volume to w.
func (v Volumes) Backup(ctx context.Context, name string, w io.Writer) (volume.Summary, error) {
	return v.mapped(ctx, nil, w, "backup", name)
}

// Restore makes a new volume from a backup. private is the text of the key
// for an encrypted one. The step inside does the decrypting, so that a file
// that turns out to be damaged at its very end still leaves nothing behind.
// The key goes ahead of the backup on standard input: other programs could see
// it as an argument.
func (v Volumes) Restore(ctx context.Context, name string, r io.Reader, private []byte) (volume.Summary, error) {
	if len(private) == 0 {
		return v.mapped(ctx, r, nil, "restore", name)
	}
	size := binary.BigEndian.AppendUint32(nil, uint32(len(private)))
	return v.mapped(ctx, io.MultiReader(bytes.NewReader(size), bytes.NewReader(private), r), nil, "restore", name, "key")
}

// keyAhead reads what Restore puts ahead of a backup.
func keyAhead(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(size[:]))
	b, err := io.ReadAll(io.LimitReader(r, n))
	if err == nil && (n == 0 || int64(len(b)) != n) {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}

type volumeResult struct {
	Error   string         `json:"error,omitempty"`
	Summary volume.Summary `json:"summary"`
}

func (v Volumes) mapped(ctx context.Context, in io.Reader, out io.Writer, args ...string) (volume.Summary, error) {
	exe, err := os.Executable()
	if err != nil {
		return volume.Summary{}, err
	}
	runtime.LockOSThread() // see Supervise
	defer runtime.UnlockOSThread()
	cmd := exec.CommandContext(ctx, exe, append([]string{"--engine-dir", v.paths.Bin, CmdWait, CmdVolume}, args...)...)
	var result strings.Builder
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, &result
	if in != nil {
		cmd.WaitDelay = 2 * time.Second // when a refused backup still waits for more input
	}
	if err := startMapped(cmd, 0, func(int) error { return nil }); err != nil {
		return volume.Summary{}, err
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return volume.Summary{}, ctx.Err()
	}
	var r volumeResult
	if json.Unmarshal([]byte(result.String()), &r) != nil {
		return volume.Summary{}, fmt.Errorf("the volume helper failed: %v: %s", err, strings.TrimSpace(result.String()))
	}
	if r.Error != "" {
		return r.Summary, errors.New(r.Error)
	}
	return r.Summary, err
}

// VolumeStep does the work inside. Its result goes to standard error, because
// standard output carries the backup.
func VolumeStep(p Paths, args []string) error {
	if os.Getuid() != 0 || !mappedHere() {
		return errors.New("this command is started by gccontainers only")
	}
	syscall.Umask(0o077)
	var r volumeResult
	var err error
	s := p.volumes()
	switch {
	case len(args) == 4 && args[0] == "create":
		uid, e1 := strconv.Atoi(args[2])
		gid, e2 := strconv.Atoi(args[3])
		if err = errors.Join(e1, e2); err == nil {
			err = s.Create(args[1], uid, gid)
		}
	case len(args) == 2 && args[0] == "remove":
		err = s.Remove(args[1])
	case len(args) == 2 && args[0] == "backup":
		r.Summary, err = s.Backup(args[1], os.Stdout)
	case (len(args) == 2 || len(args) == 3 && args[2] == "key") && args[0] == "restore":
		var private []byte
		if len(args) == 3 {
			private, err = keyAhead(os.Stdin)
		}
		var in io.Reader
		if err == nil {
			in, err = volume.Open(os.Stdin, private)
		}
		if err == nil {
			r.Summary, err = s.Restore(args[1], in)
		}
	default:
		err = errors.New("unknown volume task")
	}
	if err != nil {
		r.Error = err.Error()
	}
	return json.NewEncoder(os.Stderr).Encode(r)
}

// mappedHere tells a user namespace of ours from the computer's own.
func mappedHere() bool {
	b, err := os.ReadFile("/proc/self/uid_map")
	return err == nil && strings.Join(strings.Fields(string(b)), " ") != "0 0 4294967295"
}
