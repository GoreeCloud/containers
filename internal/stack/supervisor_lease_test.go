package stack

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSupervisorLeaseExclusivity(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	a, e := acquireSupervisorLease(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	if b, e := acquireSupervisorLease(ctx, p); e == nil {
		b.close()
		t.Fatal("competing supervisor admitted")
	}
	// Session operations still have an independent lock.
	b, e := acquireLocalLease(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.check(); e != nil {
		t.Fatal(e)
	}
	b.close()
	if e = a.check(); e != nil {
		t.Fatal(e)
	}
	a.close()
	c, e := acquireSupervisorLease(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	if e = c.check(); e != nil {
		t.Fatal(e)
	}
}
func TestSupervisorLeaseRejectsReplacedOrUnsafeLock(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	a, e := acquireSupervisorLease(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	lock := filepath.Join(p, "local-supervisor.lock")
	if e = os.Rename(lock, lock+".old"); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(lock+".old", lock); e != nil {
		t.Fatal(e)
	}
	if e = a.check(); e == nil {
		t.Fatal("replaced lock accepted")
	}
	if b, e := acquireSupervisorLease(ctx, p); e == nil {
		b.close()
		t.Fatal("unsafe lock accepted")
	}
}
