// Package volume keeps files that outlive a container, and backs them up.
//
// Everything here works on plain directories. It must run where the
// container's user IDs mean the same as they do in the container; see
// engine.Volumes for how that is arranged.
package volume

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	metaSchema = "goreecloud.containers.volume/v1alpha1"
	metaFile   = "volume.json"
	dataDir    = "data"
	newPrefix  = ".new-"
	gonePrefix = ".gone-"
)

// Meta is what a volume records about itself.
type Meta struct {
	Schema  string    `json:"schema"`
	Name    string    `json:"name"`
	Created time.Time `json:"createdAt"`
}

// Store is one directory of volumes. Callers hold the engine's lock, except
// for Restore.
type Store struct{ Dir string }

// Data is the directory a container sees.
func (s Store) Data(name string) string { return filepath.Join(s.Dir, name, dataDir) }

// Read returns what a volume records, or an os.ErrNotExist error.
func (s Store) Read(name string) (Meta, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, name, metaFile))
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil || m.Schema != metaSchema || m.Name != name {
		return Meta{}, fmt.Errorf("the record of volume %s is damaged: %s", name, filepath.Join(s.Dir, name, metaFile))
	}
	return m, nil
}

// List names every volume.
func (s Store) List() ([]string, error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// Create makes an empty volume that belongs to the given user.
func (s Store) Create(name string, uid, gid int) error {
	return s.build(name, func(dir string) error {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil { // whatever the umask
			return err
		}
		return os.Lchown(dir, uid, gid)
	})
}

// Restore makes a new volume from a backup. The volume only appears once the
// whole backup has been read and matches its own checksum. Several may run at
// a time, also beside other work.
func (s Store) Restore(name string, r io.Reader) (Summary, error) {
	var sum Summary
	err := s.build(name, func(dir string) (err error) {
		sum, err = unpack(r, dir)
		return err
	})
	return sum, err
}

func (s Store) build(name string, fill func(dir string) error) error {
	if err := s.sweep(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(s.Dir, name)); err == nil {
		return fmt.Errorf("there already is a volume named %s", name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, mine, err := s.begin()
	if err != nil {
		return err
	}
	defer mine.Close()
	defer os.RemoveAll(tmp) // gone already if all went well
	if err := fill(filepath.Join(tmp, dataDir)); err != nil {
		return err
	}
	b, err := json.Marshal(Meta{metaSchema, name, time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, metaFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	// Everything must be on disk before the name says that it is there.
	if err := syncFS(tmp); err != nil {
		return err
	}
	return Name(tmp, filepath.Join(s.Dir, name))
}

// begin makes a folder for unfinished work that no other command sweeps away
// until the returned file is closed, or this program ends.
func (s Store) begin() (string, *os.File, error) {
	for range 100 {
		tmp, err := os.MkdirTemp(s.Dir, newPrefix)
		if err != nil {
			return "", nil, err
		}
		f, err := claim(tmp)
		if err == nil {
			return tmp, f, nil
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errClaimed) {
			os.Remove(tmp)
			return "", nil, err
		}
		// Somebody swept it in the moment before it was claimed.
	}
	return "", nil, errors.New("other commands keep removing unfinished work")
}

var errClaimed = errors.New("another command is working on it")

// claim marks a folder as being worked on, or returns errClaimed.
func claim(dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); errors.Is(err, unix.EWOULDBLOCK) {
		f.Close()
		return nil, errClaimed
	} else if err != nil {
		f.Close()
		return nil, err
	}
	// It may have been removed between the two steps.
	here, err := os.Lstat(dir)
	if err == nil {
		var held os.FileInfo
		if held, err = f.Stat(); err == nil && !os.SameFile(here, held) {
			err = os.ErrNotExist
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Name gives finished work its real name, and never replaces anything.
func Name(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) { // some file systems only offer this way
		if err = os.Link(from, to); err == nil {
			err = os.Remove(from)
		}
	}
	if err != nil {
		return fmt.Errorf("give it its name: %w", err)
	}
	return syncFS(filepath.Dir(to))
}

// Remove deletes a volume and everything in it.
func (s Store) Remove(name string) error {
	if err := s.sweep(); err != nil {
		return err
	}
	// Renamed first, so that an interrupted removal never leaves half a volume.
	gone := filepath.Join(s.Dir, gonePrefix+name)
	if err := os.Rename(filepath.Join(s.Dir, name), gone); err != nil {
		return err
	}
	return os.RemoveAll(gone)
}

// sweep finishes what an interrupted command left behind. What a running one
// still works on is claimed, and stays.
func (s Store) sweep() error {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), newPrefix) || strings.HasPrefix(e.Name(), gonePrefix) {
			dir := filepath.Join(s.Dir, e.Name())
			f, err := claim(dir)
			if errors.Is(err, errClaimed) || errors.Is(err, os.ErrNotExist) {
				continue
			} else if err == nil {
				defer f.Close()
			} else if !errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP) { // nobody works in what is no folder
				return err
			}
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
		}
	}
	return nil
}

func syncFS(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}
