// Package logfile keeps what a container prints, within a fixed size.
package logfile

import (
	"errors"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Limit is how large one file may get. The one before it is kept too, so a
// container never takes more than twice this.
const Limit = 8 << 20

// Old is where the previous file goes.
func Old(path string) string { return path + ".1" }

// Writer appends to a file and starts a new one when it is full. It never
// returns an error: a program must not fail or wait because its log cannot
// be written.
type Writer struct {
	Path  string
	Limit int64

	mu   sync.Mutex
	f    *os.File
	size int64
}

func (w *Writer) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil && w.size > 0 && w.size+int64(len(b)) > w.Limit {
		w.f.Close()
		w.f = nil
		if os.Rename(w.Path, Old(w.Path)) != nil {
			os.Truncate(w.Path, 0) // the limit matters more than old output
		}
	}
	if w.f == nil {
		if err := w.open(); err != nil {
			return len(b), nil
		}
	}
	n, err := w.f.Write(b)
	w.size += int64(n)
	if err != nil {
		w.f.Close()
		w.f = nil // try again from the start with the next piece
	}
	return len(b), nil
}

func (w *Writer) open() error {
	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return errors.Join(err, errors.New("not a regular file"))
	}
	w.f, w.size = f, info.Size()
	return nil
}

// Read copies everything that is kept, oldest first.
func Read(path string, out io.Writer) error {
	open := func(p string) (*os.File, error) { return os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW, 0) }
	now, err := open(path)
	if err != nil {
		return err
	}
	defer func() { now.Close() }()
	if old, err := open(Old(path)); err == nil {
		defer old.Close()
		// The file may have become the old one between the two steps.
		a, e1 := now.Stat()
		b, e2 := old.Stat()
		if e1 == nil && e2 == nil && os.SameFile(a, b) {
			if next, err := open(path); err == nil {
				now.Close()
				now = next
			} else {
				_, err = io.Copy(out, old)
				return err
			}
		}
		if _, err := io.Copy(out, old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err = io.Copy(out, now)
	return err
}

// Remove deletes everything that is kept.
func Remove(path string) error {
	var err error
	for _, p := range []string{path, Old(path)} {
		if e := os.Remove(p); !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}
