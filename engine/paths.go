// Package engine starts and supervises a private, rootless containerd.
//
// Nothing here talks to Docker, Podman or a system containerd. The engine has
// its own socket, state and content, all owned by the person who started it.
package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Unit is the systemd user unit that holds the engine and its containers.
const Unit = "gccontainers-engine.service"

// Paths are the places one person's engine uses.
type Paths struct {
	Runtime string // private, cleared at logout or reboot: socket and state
	Data    string // private, kept: images, layers, logs
	Bin     string // containerd, containerd-shim-runc-v2, runc and the gccontainers helpers
}

func (p Paths) Socket() string    { return filepath.Join(p.Runtime, "engine.sock") }
func (p Paths) Lock() string      { return filepath.Join(p.Runtime, "lock") }
func (p Paths) PID() string       { return filepath.Join(p.Runtime, "containerd.pid") }
func (p Paths) Config() string    { return filepath.Join(p.Runtime, "containerd.toml") }
func (p Paths) EngineLog() string { return filepath.Join(p.Data, "engine.log") }
func (p Paths) Log(name string) string {
	return filepath.Join(p.Data, "logs", name+".log")
}

// LogProgram writes what containers print; see cmd/gccontainers-log.
const LogProgram = "gccontainers-log"

// NetProgram joins containers to private networks; see cmd/gccontainers-net.
const NetProgram = "gccontainers-net"

func (p Paths) Logger() string   { return filepath.Join(p.Bin, LogProgram) }
func (p Paths) Attacher() string { return filepath.Join(p.Bin, NetProgram) }

// Etc holds the few settings files that each container is given.
func (p Paths) Etc() string { return filepath.Join(p.Data, "etc") }

// Ports is where the engine hears of containers and takes over their ports.
func (p Paths) Ports() string { return filepath.Join(p.Runtime, "ports.sock") }

// Out is where the engine hears of containers that may go out to the internet,
// and Names where the programs that carry their traffic ask for containers.
func (p Paths) Out() string   { return filepath.Join(p.Runtime, "out.sock") }
func (p Paths) Names() string { return filepath.Join(p.Runtime, "names.sock") }

// FindPaths works out the directories without creating anything.
func FindPaths(bin string) (Paths, error) {
	run := os.Getenv("XDG_RUNTIME_DIR")
	if run == "" {
		run = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Paths{}, err
		}
		data = filepath.Join(home, ".local", "share")
	}
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return Paths{}, err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return Paths{}, err
		}
		bin = filepath.Join(filepath.Dir(filepath.Dir(exe)), "libexec", "gccontainers")
	}
	p := Paths{filepath.Join(run, "gccontainers"), filepath.Join(data, "gccontainers"), bin}
	for _, d := range []string{p.Runtime, p.Data, p.Bin} {
		if !filepath.IsAbs(d) {
			return Paths{}, fmt.Errorf("%s is not a full path", d)
		}
	}
	return p, nil
}

// Prepare creates the private directories, and refuses ones it cannot trust.
func (p Paths) Prepare() error {
	for _, d := range []string{p.Runtime, p.Data, filepath.Join(p.Data, "logs"), filepath.Join(p.Data, "volumes"), p.Etc()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := checkOwned(d, os.ModeDir, 0o077, false); err != nil {
			return err
		}
	}
	return nil
}

// sharedError is a file or folder that other users can reach or change.
type sharedError struct {
	path            string
	mode, forbidden os.FileMode
}

func (e sharedError) Error() string {
	return fmt.Sprintf("%s can be reached or changed by other users (mode %o); %s", e.path, e.mode, e.fix())
}

func (e sharedError) fix() string {
	rights := "w"
	if e.forbidden == 0o077 {
		rights = "rwx"
	}
	return fmt.Sprintf("run: chmod go-%s '%s'", rights, e.path)
}

// checkOwned refuses path if it is the wrong kind of file, has any forbidden
// permission, or belongs to anyone but this user (or root, where allowed).
func checkOwned(path string, kind, forbidden os.FileMode, rootMayOwn bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case info.Mode().Type() != kind:
		return fmt.Errorf("%s is not the expected kind of file", path)
	case !ok || (st.Uid != uint32(os.Getuid()) && !(rootMayOwn && st.Uid == 0)):
		return fmt.Errorf("%s belongs to someone else", path)
	case info.Mode().Perm()&forbidden != 0:
		return sharedError{path, info.Mode().Perm(), forbidden}
	}
	return nil
}

// checkBinaries refuses engine programs that another user could replace.
func (p Paths) checkBinaries() error {
	if err := checkOwned(p.Bin, os.ModeDir, 0o022, true); err != nil {
		return err
	}
	for _, b := range []string{"containerd", "containerd-shim-runc-v2", "runc", LogProgram, NetProgram} {
		f := filepath.Join(p.Bin, b)
		if err := checkOwned(f, 0, 0o022, true); errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s is missing from %s", b, p.Bin)
		} else if err != nil {
			return err
		}
		if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o100 == 0 {
			return fmt.Errorf("%s cannot be run", f)
		}
	}
	return nil
}
