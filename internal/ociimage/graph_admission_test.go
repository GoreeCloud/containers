package ociimage

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type unreadGraphInput struct{ read bool }

func (r *unreadGraphInput) Read([]byte) (int, error) {
	r.read = true
	return 0, io.EOF
}

func TestGraphAdmissionAcrossProcesses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot staging required")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(parent)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := acquireGraphAdmission(context.Background(), root, info)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	// A separately opened descriptor in this process must contend too.
	if another, err := acquireGraphAdmission(context.Background(), root, info); err == nil {
		another.Close()
		t.Fatal("second admission on the same parent succeeded")
	}
	runChild := func(mode string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGraphAdmissionHelper$")
		cmd.Env = []string{"GC_GRAPH_ADMISSION_CHILD=" + mode, "GC_GRAPH_ADMISSION_PARENT=" + parent}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "GRAPH_ADMISSION_"+mode) {
			t.Fatalf("child failed: %v: %s", err, out)
		}
	}
	runChild("busy")
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("refused stage created output or lock artifacts")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	// The child deliberately exits without unlocking or closing the file.
	runChild("exit")
	recovered, err := acquireGraphAdmission(context.Background(), root, info)
	if err != nil {
		t.Fatalf("process exit did not release admission: %v", err)
	}
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}
	layer := graphFixture(t, graphFixtureEntry{"file", "inert", "", '0'})
	report, err := StageLayerGraphDisk(context.Background(), []LayerInput{layer}, parent)
	if err != nil || !report.ParentAdmissionVerified || !report.FinalTreeVerified {
		t.Fatalf("retry failed after release: %+v %v", report, err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
		t.Fatal("successful stage retained a lock or spool artifact")
	}
}

func TestGraphAdmissionHelper(t *testing.T) {
	mode := os.Getenv("GC_GRAPH_ADMISSION_CHILD")
	if mode == "" {
		return
	}
	parent := os.Getenv("GC_GRAPH_ADMISSION_PARENT")
	switch mode {
	case "busy":
		for _, stage := range []func(context.Context, []LayerInput, string) (StagedGraph, error){StageLayerGraph, StageLayerGraphDisk} {
			reader := &unreadGraphInput{}
			pin := dockerArchiveFixturePin([]byte("fixture"))
			layer := LayerInput{Reader: reader, Media: MediaLayer, Digest: pin, DiffID: pin, Size: 512}
			r, err := stage(context.Background(), []LayerInput{layer}, parent)
			if err == nil || !strings.Contains(err.Error(), "staging parent busy") || reader.read || r.Directory != "" {
				t.Fatalf("busy admission did not refuse before reading: %+v %v", r, err)
			}
		}
	case "exit":
		root, err := os.OpenRoot(parent)
		if err != nil {
			t.Fatal(err)
		}
		info, err := root.Lstat(".")
		if err != nil {
			t.Fatal(err)
		}
		f, err := acquireGraphAdmission(context.Background(), root, info)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("GRAPH_ADMISSION_exit")
		// Keep the descriptor reachable until the process exits.
		_ = f.Fd()
		os.Exit(0)
	default:
		t.Fatal("unexpected helper mode")
	}
	fmt.Println("GRAPH_ADMISSION_" + mode)
}

func TestGraphAdmissionScopeAndCancellation(t *testing.T) {
	one, two := t.TempDir(), t.TempDir()
	open := func(name string) (*os.Root, os.FileInfo) {
		t.Helper()
		if err := os.Chmod(name, 0700); err != nil {
			t.Fatal(err)
		}
		r, err := os.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		info, err := r.Lstat(".")
		if err != nil {
			t.Fatal(err)
		}
		return r, info
	}
	r1, i1 := open(one)
	r2, i2 := open(two)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f, err := acquireGraphAdmission(ctx, r1, i1); err == nil {
		f.Close()
		t.Fatal("canceled admission succeeded")
	}
	if f, err := acquireGraphAdmission(context.Background(), r1, i2); err == nil {
		f.Close()
		t.Fatal("wrong expected inode accepted")
	}
	first, err := acquireGraphAdmission(context.Background(), r1, i1)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := acquireGraphAdmission(context.Background(), r2, i2)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	// Explicitly document the boundary: distinct directory inodes do not
	// share admission, even if they happen to use one filesystem.
}
