package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type stoppedBoundRunner struct{ bundle, status string }

func (r stoppedBoundRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) != 4 || args[2] != "state" {
		return nil, errors.New("unexpected runtime mutation")
	}
	pid := 0
	if r.status == "running" {
		pid = os.Getpid()
	}
	return json.Marshal(map[string]any{"id": "worker", "status": r.status, "pid": pid, "bundle": r.bundle})
}
func TestBoundStopReview(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"stopped", "live", "wrong-pin", "legacy", "replaced", "boot", "running"} {
		t.Run(mode, func(t *testing.T) {
			root := journalFixture(t)
			dir := filepath.Join(root, "worker")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			i, e := os.Stat(dir)
			if e != nil {
				t.Fatal(e)
			}
			st := i.Sys().(*syscall.Stat_t)
			boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if e != nil {
				t.Fatal(e)
			}
			b := InstanceBinding{ID: "worker", Bundle: "/synthetic/fixture", MetadataDevice: uint64(st.Dev), MetadataInode: st.Ino, ProcessPID: 2147483647, BootSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(boot)), ProcessSHA256: "sha256:" + strings.Repeat("a", 64)}
			if mode == "live" {
				b.ProcessPID = int64(os.Getpid())
				raw, e := os.ReadFile("/proc/self/stat")
				if e != nil {
					t.Fatal(e)
				}
				g, e := procGeneration(string(raw), b.ProcessPID)
				if e != nil {
					t.Fatal(e)
				}
				b.ProcessSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprintf("goreecloud-process-v1\x00%s\x00%d\x00%s", strings.TrimSpace(string(boot)), b.ProcessPID, g))))
			}
			if mode == "replaced" {
				b.MetadataInode++
			}
			if mode == "boot" {
				b.BootSHA256 = "sha256:" + strings.Repeat("b", 64)
			}
			original := &b
			if mode == "legacy" {
				original = nil
			}
			_, e = runJournaledMutation(ctx, root, "worker", "kill", original, func() ([]byte, error) { return nil, errors.New("synthetic interruption") })
			if !errors.Is(e, ErrUnresolvedMutation) {
				t.Fatal(e)
			}
			p := filepath.Join(root, "journal/worker.pending")
			raw, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			pin := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
			if mode == "wrong-pin" {
				pin = "sha256:" + strings.Repeat("0", 64)
			}
			status := "stopped"
			if mode == "running" {
				status = "running"
			}
			rt, e := New("/usr/bin/runc", root, stoppedBoundRunner{b.Bundle, status})
			if e != nil {
				t.Fatal(e)
			}
			pending, e := ReadPendingMutation(ctx, root, "worker")
			if e != nil || !pending.Pending || pending.Operation != "kill" {
				t.Fatal(pending, e)
			}
			r, e := rt.ReviewBoundStop(ctx, "worker", pin)
			if (e == nil) != (mode == "stopped") || r.RecoveryAuthorized || r.JournalCleared || !r.RecoveryRequired {
				t.Fatal(r, e)
			}
			if mode == "stopped" && (!r.OriginalBindingRecorded || !r.StoppedMetadataVerified || !r.OriginalProcessAbsent) {
				t.Fatal(r)
			}
			receipt, err := rt.RecordBoundStopReview(ctx, "worker", pin)
			if err == nil || receipt.ReceiptPersisted || receipt.JournalCleared || receipt.RecoveryAuthorized {
				t.Fatal("legacy/incomplete receipt admitted", receipt, err)
			}
			after, e := os.ReadFile(p)
			if e != nil || string(after) != string(raw) {
				t.Fatal("journal changed", e)
			}
		})
	}
}
