package volume

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestReciprocalCopyParents(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	a, b := t.TempDir(), t.TempDir()
	for _, p := range []string{a, b} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, p := range []string{a, b} {
		if _, e := Create(ctx, p, "source"); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(p, "source", "data"), []byte("synthetic "+filepath.Base(p)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		wg.Add(1)
		go func(pair [2]string) {
			defer wg.Done()
			<-start
			_, e := Backup(ctx, pair[0], "source", pair[1])
			errs <- e
		}(pair)
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{a, b} {
		n, e := Count(ctx, p)
		if e != nil || n != 2 {
			t.Fatal(n, e)
		}
	}
}
func TestCopyParentLockFailureReleasesFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	a, b := t.TempDir(), t.TempDir()
	for _, p := range []string{a, b} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	x, e := open(a)
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	y, e := open(b)
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	xi, e := x.Stat(".")
	if e != nil {
		t.Fatal(e)
	}
	yi, e := y.Stat(".")
	if e != nil {
		t.Fatal(e)
	}
	xs, ys := xi.Sys().(*syscall.Stat_t), yi.Sys().(*syscall.Stat_t)
	if xs.Dev > ys.Dev || (xs.Dev == ys.Dev && xs.Ino > ys.Ino) {
		x, y = y, x
	}
	if _, e = lockCopyParents(context.Background(), x, x); e == nil {
		t.Fatal("aliased lock admitted")
	}
	lock, e := lockStore(context.Background(), y, syscall.LOCK_EX)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, e = lockCopyParents(ctx, x, y); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	check, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	first, e := lockStore(check, x, syscall.LOCK_EX)
	if e != nil {
		t.Fatal("first lock leaked", e)
	}
	first.Close()
}
