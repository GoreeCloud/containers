package stack

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSupervisorBudgetAcrossGenerations(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	for i, c := range []string{"a", "b", "c"} {
		l, e := acquireLocalLease(ctx, p)
		if e != nil {
			t.Fatal(e)
		}
		pin := "sha256:" + strings.Repeat(c, 64)
		check, n, e := consumeSupervisorBudget(ctx, l.root, pin, failureSetKey(pin, []string{"fixture"}))
		if i < 2 {
			if e != nil || n != i+1 {
				t.Fatal(n, e)
			}
			if e = check(); e != nil {
				t.Fatal(e)
			}
			if _, _, e = consumeSupervisorBudget(ctx, l.root, pin, failureSetKey(pin, []string{"different"})); e == nil {
				t.Fatal("same generation replay")
			}
		} else if e == nil || n != 2 {
			t.Fatal("third generation admitted", n, e)
		}
		l.close()
	}
}
func TestSupervisorBudgetMalformedOrGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	for _, slot := range []int{1, 2} {
		p := t.TempDir()
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(p, budgetName(slot)), []byte("{"), 0600); e != nil {
			t.Fatal(e)
		}
		l, e := acquireLocalLease(context.Background(), p)
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = consumeSupervisorBudget(context.Background(), l.root, testSupervisorPin, failureSetKey(testSupervisorPin, []string{"fixture"})); e == nil {
			t.Fatal("uncertain budget accepted")
		}
		if _, e = os.Stat(filepath.Join(p, budgetName(slot))); e != nil {
			t.Fatal(e)
		}
		l.close()
	}
}
func TestSupervisorBudgetHistoryChanged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := acquireLocalLease(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	check, _, e := consumeSupervisorBudget(context.Background(), l.root, testSupervisorPin, failureSetKey(testSupervisorPin, []string{"fixture"}))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(p, budgetName(1)), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = check(); e == nil {
		t.Fatal("modified budget accepted")
	}
}
