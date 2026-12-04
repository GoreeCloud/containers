package volume

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func copyFixtureRoots(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() == 0 || runtime.GOARCH != "amd64" {
		t.Skip("qualified rootless Linux amd64")
	}
	source, base := t.TempDir(), t.TempDir()
	for _, p := range []string{source, base} {
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(source, "data"), []byte("synthetic private data"), 0600); e != nil {
		t.Fatal(e)
	}
	return source, base
}

func TestAtomicPublicationRefusesLateEmptyTarget(t *testing.T) {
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
	count := 0
	var original os.FileInfo
	_, e = publishCopy(context.Background(), src, dst, base, "target", "", true, func() error {
		count++
		if count == 2 {
			if e := dst.Mkdir("target", 0700); e != nil {
				return e
			}
			original, e = dst.Lstat("target")
			return e
		}
		return nil
	})
	if e == nil || original == nil {
		t.Fatal("late target was admitted", e)
	}
	now, e := dst.Lstat("target")
	if e != nil || !os.SameFile(original, now) {
		t.Fatal("target changed", e)
	}
	entries, e := os.ReadDir(filepath.Join(base, "target"))
	if e != nil || len(entries) != 0 {
		t.Fatal("existing empty target overwritten", e)
	}
	entries, e = os.ReadDir(base)
	if e != nil || len(entries) != 1 {
		t.Fatal("failed stage left unexpected files", e)
	}
}

// The child acts only on synthetic temporary roots supplied by this test.
func TestInterruptedVolumeCopyChild(t *testing.T) {
	if os.Getenv("GC_TEST_VOLUME_COPY_CHILD") != "1" {
		return
	}
	source, base := os.Getenv("GC_TEST_VOLUME_COPY_SOURCE"), os.Getenv("GC_TEST_VOLUME_COPY_BASE")
	if !separate(source, base) {
		t.Fatal("separate fixtures required")
	}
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
	ctx := context.Background()
	lock, e := lockStore(ctx, dst, syscall.LOCK_EX)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	count := 0
	_, e = publishCopy(ctx, src, dst, base, "restored", "", true, func() error {
		count++
		if count == 2 {
			fmt.Println("STAGED_COPY_READY")
			time.Sleep(20 * time.Second)
			return errors.New("fixture watchdog")
		}
		return nil
	})
	t.Fatal("child returned", e)
}

func TestVolumeCopyProcessDeathLeavesNoPublishedTarget(t *testing.T) {
	source, base := copyFixtureRoots(t)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestInterruptedVolumeCopyChild$")
	cmd.Env = append(os.Environ(), "GC_TEST_VOLUME_COPY_CHILD=1", "GC_TEST_VOLUME_COPY_SOURCE="+source, "GC_TEST_VOLUME_COPY_BASE="+base)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if sc.Text() == "STAGED_COPY_READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("child did not stage payload")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, e = os.Lstat(filepath.Join(base, "restored")); !os.IsNotExist(e) {
		t.Fatal("premature publication", e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	waited = true
	if e == nil || cmd.ProcessState.Success() {
		t.Fatal("child did not terminate abnormally")
	}
	if _, e = os.Lstat(filepath.Join(base, "restored")); !os.IsNotExist(e) {
		t.Fatal("interrupted copy published target", e)
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".gc-copy-") {
		t.Fatal("staging evidence absent", e)
	}
	stage := filepath.Join(base, entries[0].Name())
	// Obtain the independent content pin from the unchanged original source,
	// not the interrupted stage. Preserve the stage even after recovery.
	src, e := open(source)
	if e != nil {
		t.Fatal(e)
	}
	expected, e := copyPayload(ctx, src, nil)
	src.Close()
	if e != nil {
		t.Fatal(e)
	}
	dest := t.TempDir()
	if e = os.Chmod(dest, 0700); e != nil {
		t.Fatal(e)
	}
	name := entries[0].Name()
	if _, e = RecoverStaged(ctx, base, name, "sha256:"+strings.Repeat("0", 64), dest, "recovered"); e == nil {
		t.Fatal("wrong independent pin admitted")
	}
	if _, e = RecoverStaged(ctx, base, name, expected.ContentSHA256, base, "recovered"); e == nil {
		t.Fatal("same parent admitted")
	}
	if n, e := Count(ctx, dest); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	result, e := RecoverStaged(ctx, base, name, expected.ContentSHA256, dest, "recovered")
	if e != nil || !result.Restored || result.ApplicationConsistent || result.MountVerified || result.ContentSHA256 != expected.ContentSHA256 {
		t.Fatal(result, e)
	}
	if _, e = VerifyBackup(ctx, result.Directory, expected.ContentSHA256); e != nil {
		t.Fatal(e)
	}
	if _, e = RecoverStaged(ctx, base, name, expected.ContentSHA256, dest, "recovered"); e == nil {
		t.Fatal("existing target admitted")
	}
	if _, e = ReviewStaged(ctx, base, name, expected.ContentSHA256); e != nil {
		t.Fatal("stage lost", e)
	}

	if b, e := os.ReadFile(filepath.Join(stage, "data")); e != nil || string(b) != "synthetic private data" {
		t.Fatal("staged evidence changed", e)
	}
	review, e := ReviewStaging(ctx, base)
	if e != nil || review.InterruptedStagingDirectories != 1 || review.PublishedDirectories != 0 || !review.ReviewRequired || review.PublicationAuthorized || review.CleanupAuthorized {
		t.Fatal(review, e)
	}
	if _, e = Count(ctx, base); e == nil {
		t.Fatal("staging accepted as normal inventory")
	}
	if _, e = Create(ctx, base, "unrelated"); e == nil {
		t.Fatal("new create ignored unfinished staging")
	}
	if _, e = VerifyBackup(ctx, stage, "sha256:"+strings.Repeat("0", 64)); e == nil || !strings.Contains(e.Error(), "staging") {
		t.Fatal("staging backup accepted", e)
	}
	r, e := Inspect(ctx, base, "restored")
	if e != nil || r.Exists {
		t.Fatal("final target exists", r, e)
	}
}
