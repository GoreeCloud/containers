package volume

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCopyCapacityBudget(t *testing.T) {
	r := BackupReport{Files: 2, Bytes: 4097, entries: 4}
	st := syscall.Statfs_t{Bsize: 4096, Frsize: 4096, Blocks: 100000, Files: 1000, Bavail: 16402, Ffree: 132}
	if e := checkCapacityBudget(st, r, false); e != nil {
		t.Fatal(e)
	}
	a := st
	a.Bavail--
	if e := checkCapacityBudget(a, r, false); e == nil {
		t.Fatal("low bytes accepted")
	}
	a = st
	a.Ffree--
	if e := checkCapacityBudget(a, r, false); e == nil {
		t.Fatal("low inodes accepted")
	}
	a = st
	a.Files = 0
	if e := checkCapacityBudget(a, r, false); e == nil {
		t.Fatal("unknown inode capacity accepted")
	}
	a = st
	a.Bavail = 16384
	a.Ffree = 128
	if e := checkCapacityBudget(a, r, true); e != nil {
		t.Fatal(e)
	}
	a.Bavail--
	if e := checkCapacityBudget(a, r, true); e == nil {
		t.Fatal("post-copy reserve accepted")
	}
	r.Bytes = maxBackupBytes + 1
	if e := checkCapacityBudget(st, r, false); e == nil {
		t.Fatal("unbounded inventory accepted")
	}
}

func TestCopyCapacityRefusalPreservesSourceAndNoTarget(t *testing.T) {
	for _, late := range []bool{false, true} {
		source, base := copyFixtureRoots(t)
		src, e := open(source)
		if e != nil {
			t.Fatal(e)
		}
		defer src.Close()
		dst, e := open(base)
		if e != nil {
			t.Fatal(e)
		}
		defer dst.Close()
		calls := 0
		_, e = publishCopyChecked(context.Background(), src, dst, base, "target", "", false, func() error { return nil }, func(_ *os.File, r BackupReport, post bool) error {
			calls++
			if r.Files != 1 || r.entries != 2 {
				t.Fatal(r)
			}
			if post == late {
				return errors.New("synthetic capacity refusal")
			}
			return nil
		})
		if e == nil || calls != 1+int(uint64Bool(late)) {
			t.Fatal(e, calls)
		}
		entries, e := os.ReadDir(base)
		if e != nil || len(entries) != 0 {
			t.Fatal("destination not empty", e)
		}
		data, e := os.ReadFile(filepath.Join(source, "data"))
		if e != nil || string(data) != "synthetic private data" {
			t.Fatal("source changed", e)
		}
	}
}

func TestCopyCapacityPreflightPinsSourceRevision(t *testing.T) {
	source, base := copyFixtureRoots(t)
	src, e := open(source)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	dst, e := open(base)
	if e != nil {
		t.Fatal(e)
	}
	defer dst.Close()
	_, e = publishCopyChecked(context.Background(), src, dst, base, "target", "", false, func() error { return nil }, func(_ *os.File, _ BackupReport, post bool) error {
		if !post {
			return os.WriteFile(filepath.Join(source, "data"), []byte("changed after preflight"), 0600)
		}
		return nil
	})
	if e == nil {
		t.Fatal("changed source accepted")
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 0 {
		t.Fatal("destination not empty", e)
	}
}
