package logfile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOutputIsKeptWithinTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "one.log")
	w := &Writer{Path: path, Limit: 1000}
	for i := range 500 {
		fmt.Fprintf(w, "line %d\n", i)
		var total int64
		for _, p := range []string{path, Old(path)} {
			if info, err := os.Stat(p); err == nil {
				total += info.Size()
			}
		}
		if total > 2000 {
			t.Fatalf("%d bytes after line %d", total, i)
		}
	}
	var out bytes.Buffer
	if err := Read(path, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if n := len(lines); n < 100 || lines[n-1] != "line 499" || lines[0] != fmt.Sprintf("line %d", 500-n) {
		t.Fatalf("%d lines, %q to %q", n, lines[0], lines[n-1])
	}
	// A second writer, as after a restart, carries on where the first ended.
	again := &Writer{Path: path, Limit: 1000}
	again.Write([]byte("restarted\n"))
	out.Reset()
	Read(path, &out)
	if !strings.HasSuffix(out.String(), "line 499\nrestarted\n") {
		t.Fatalf("%q", out.String())
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); err != nil {
		t.Fatalf("removing nothing: %v", err)
	}
	if err := Read(path, &out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%v", err)
	}
}

func TestAProgramNeverWaitsForItsLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "no", "one.log")
	w := &Writer{Path: path, Limit: 1000}
	if n, err := w.Write([]byte("lost")); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("kept"))
	if b, _ := os.ReadFile(path); string(b) != "kept" {
		t.Fatalf("%q", b)
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "one.log"), filepath.Join(dir, "other")
	os.WriteFile(other, []byte("private"), 0o600)
	os.Symlink(other, path)
	(&Writer{Path: path, Limit: 1000}).Write([]byte("x"))
	if b, _ := os.ReadFile(other); string(b) != "private" {
		t.Fatalf("%q", b)
	}
	if err := Read(path, new(bytes.Buffer)); err == nil {
		t.Fatal("read through a link")
	}
}
