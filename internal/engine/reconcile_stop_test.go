package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestScopedStopIdentity(t *testing.T) {
	const state = "/tmp/gc-vps-canary.AbCd1234/runtime/goreecloud-containers"
	const id = "gc-recovery-abcd1234-stop"
	if !recoveryCanaryIdentity(state, id) {
		t.Fatal("exact fixture refused")
	}
	for _, v := range [][2]string{{state, "other"}, {state, "gc-recovery-abcd1234-create"}, {"/home/user/runtime/goreecloud-containers", id}, {state + "/../goreecloud-containers", id}} {
		if recoveryCanaryIdentity(v[0], v[1]) {
			t.Fatal("wrong scope accepted", v)
		}
	}
	if r, e := (&Engine{StateRoot: state}).ReconcileCanaryStop(context.Background(), id, "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)); e == nil || r.JournalCleared {
		t.Fatal("unbounded host admitted", r, e)
	}
}
func TestScopedStopReceiptReplacement(t *testing.T) {
	state := journalFixture(t)
	root, e := os.OpenRoot(state)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = root.WriteFile("journal/fixture.pending", []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	before, e := root.Lstat(".")
	if e != nil {
		t.Fatal(e)
	}
	marker, e := root.Lstat("journal/fixture.pending")
	if e != nil {
		t.Fatal(e)
	}
	a := before.Sys().(*syscall.Stat_t)
	b := marker.Sys().(*syscall.Stat_t)
	r := receiptFixture()
	r.StateDevice = uint64(a.Dev)
	r.StateInode = a.Ino
	r.MarkerDevice = uint64(b.Dev)
	r.MarkerInode = b.Ino
	r.MarkerChangeSeconds = b.Ctim.Sec
	r.MarkerChangeNanoseconds = b.Ctim.Nsec
	name, pin, e := stopReceiptName(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = volumeEvidence(root, "locks/"+name, r); e != nil {
		t.Fatal(e)
	}
	if e = matchStopReceipt(root, r.ID, r.JournalSHA256, pin, before, marker, r.Review); e != nil {
		t.Fatal(e)
	}
	if e = root.Rename("journal/fixture.pending", "locks/original-marker"); e != nil {
		t.Fatal(e)
	}
	if e = root.WriteFile("journal/fixture.pending", []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	changed, e := root.Lstat("journal/fixture.pending")
	if e != nil {
		t.Fatal(e)
	}
	if e = matchStopReceipt(root, r.ID, r.JournalSHA256, pin, before, changed, r.Review); e == nil {
		t.Fatal("same bytes replacement admitted")
	}
}
func TestScopedStopArchive(t *testing.T) {
	rec := journalRecord{Version: 4, ID: "worker", Operation: "kill", Binding: &InstanceBinding{ID: "worker", Bundle: "/fixture", MetadataInode: 1, ProcessPID: 123, BootSHA256: "sha256:" + strings.Repeat("a", 64), ProcessSHA256: "sha256:" + strings.Repeat("b", 64)}, Cgroup: &stopCgroupIntent{Path: "scope/worker", ParentDevice: 1, ParentInode: 2, Device: 1, Inode: 3}}
	raw, e := json.Marshal(rec)
	if e != nil {
		t.Fatal(e)
	}
	pin := volumeDigest(raw)
	for _, mode := range []string{"success", "interruption", "collision", "wrong-pin"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			name := "archive.json"
			expected := pin
			check := func() error { return nil }
			if mode == "interruption" {
				check = func() error { return context.Canceled }
			}
			if mode == "collision" {
				if e = root.WriteFile(name, []byte("collision"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "wrong-pin" {
				expected = "sha256:" + strings.Repeat("0", 64)
			}
			e = archiveStopIntent(root, name, expected, rec, check)
			if mode == "success" {
				if e != nil {
					t.Fatal(e)
				}
				if e = archiveStopIntent(root, name, expected, rec, check); e != nil {
					t.Fatal("exact archive retry", e)
				}
				got, e := root.ReadFile(name)
				if e != nil || string(got) != string(raw) {
					t.Fatal(e)
				}
				return
			}
			if e == nil {
				t.Fatal("unsafe archive admitted")
			}
			if mode == "interruption" {
				if !errors.Is(e, context.Canceled) {
					t.Fatal(e)
				}
				if _, e = root.Lstat(name); !os.IsNotExist(e) {
					t.Fatal("partial archive")
				}
				items, e := os.ReadDir(dir)
				if e != nil || len(items) != 1 {
					t.Fatal(items, e)
				}
				stage := filepath.Join(dir, items[0].Name())
				got, e := os.ReadFile(stage)
				if e != nil || string(got) != string(raw) {
					t.Fatal("stage lost", e)
				}
				if e = archiveStopIntent(root, name, pin, rec, func() error { return nil }); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "collision" {
				got, e := root.ReadFile(name)
				if e != nil || string(got) != "collision" {
					t.Fatal("collision changed", e)
				}
			}
		})
	}
}
