package stack

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoreeCloud/containers/internal/engine"
)

type checkpointObserver struct {
	captured map[string]engine.InstanceBinding
	changed  bool
	fail     string
}

func (f *checkpointObserver) CaptureBinding(_ context.Context, id, dir string) (engine.InstanceBinding, error) {
	if id == f.fail {
		return engine.InstanceBinding{}, errors.New("unavailable")
	}
	b := engine.InstanceBinding{ID: id, Bundle: dir, MetadataInode: 42, ProcessPID: 10, BootSHA256: "sha256:" + strings.Repeat("a", 64), ProcessSHA256: "sha256:" + strings.Repeat("b", 64)}
	f.captured[id] = b
	return b, nil
}
func (f *checkpointObserver) CheckBinding(_ context.Context, b engine.InstanceBinding) (string, error) {
	if f.changed || f.captured[b.ID] != b {
		return "", errors.New("generation changed")
	}
	return "running", nil
}
func checkpointFixture(t *testing.T) (*launchCheckpoints, *checkpointObserver) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	pre := []byte("prelaunch")
	initial := []byte("initial")
	pin := digestBytes(pre)
	for n, b := range map[string][]byte{"receipt.json": initial, "prelaunch.json": pre, "launch-intent": []byte(pin + "\n")} {
		if err = writePrelaunchRecord(root, n, b); err != nil {
			t.Fatal(err)
		}
	}
	f := &checkpointObserver{captured: map[string]engine.InstanceBinding{}}
	c := &launchCheckpoints{root: root, observer: f, prelaunch: pin, initial: digestBytes(initial), ids: map[string]string{"a": "runtime-a", "b": "runtime-b", "c": "runtime-c"}, dirs: map[string]string{"a": "/a", "b": "/b", "c": "/c"}, bindings: map[string]engine.InstanceBinding{}}
	return c, f
}
func TestLaunchCheckpointChainAndRefusals(t *testing.T) {
	ctx := context.Background()
	c, f := checkpointFixture(t)
	if err := c.capture(ctx, exerciseEvent{"running-observed", 1, []string{"a", "b"}}); err != nil {
		t.Fatal(err)
	}
	if len(c.pins) != 1 || len(c.bindings) != 2 {
		t.Fatal("missing checkpoint")
	}
	if err := c.capture(ctx, exerciseEvent{"running-observed", 2, []string{"c"}}); err != nil {
		t.Fatal(err)
	}
	raw, _, err := readPrivateRecord(c.root, launchCheckpointName(2), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var rec launchCheckpoint
	if err = json.Unmarshal(raw, &rec); err != nil || rec.PreviousSHA256 != c.pins[0] || digestBytes(raw) != c.pins[1] || rec.Bindings["c"] != c.bindings["c"] {
		t.Fatal(rec, err)
	}
	if err = c.capture(ctx, exerciseEvent{"running-observed", 2, []string{"c"}}); err == nil {
		t.Fatal("replay accepted")
	}
	f.changed = true
	if err = c.verify(ctx); err == nil {
		t.Fatal("replacement accepted")
	}
	f.changed = false
	info, err := c.root.Stat(launchCheckpointName(1))
	if err != nil {
		t.Fatal(err)
	}
	original := c.records[0]
	if err = c.root.WriteFile(launchCheckpointName(1), original, 0600); err != nil {
		t.Fatal(err)
	}
	// Even a same-byte rewrite with restored mtime changes the ctime evidence.
	if err = os.Chtimes(filepath.Join(c.root.Name(), launchCheckpointName(1)), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err = c.verify(ctx); err == nil {
		t.Fatal("checkpoint rewrite accepted")
	}
}
func TestLaunchCheckpointFailurePreservesPriorWave(t *testing.T) {
	ctx := context.Background()
	c, f := checkpointFixture(t)
	if err := c.capture(ctx, exerciseEvent{"running-observed", 1, []string{"a", "b"}}); err != nil {
		t.Fatal(err)
	}
	f.fail = "runtime-c"
	if err := c.capture(ctx, exerciseEvent{"running-observed", 2, []string{"c"}}); err == nil {
		t.Fatal("failed capture accepted")
	}
	if len(c.pins) != 1 || len(c.bindings) != 2 {
		t.Fatal("prior checkpoint lost")
	}
	if _, err := c.root.Lstat(launchCheckpointName(2)); !os.IsNotExist(err) {
		t.Fatal("failed wave published")
	}
	f.fail = ""
	if err := writePrelaunchRecord(c.root, launchCheckpointName(2), []byte("occupied")); err != nil {
		t.Fatal(err)
	}
	if err := c.capture(ctx, exerciseEvent{"running-observed", 2, []string{"c"}}); err == nil {
		t.Fatal("occupied checkpoint replaced")
	}
	raw, _, err := readPrivateRecord(c.root, launchCheckpointName(2), 64)
	if err != nil || string(raw) != "occupied" {
		t.Fatal("collision changed")
	}
}
func TestLaunchCheckpointRefusalPreventsNextWave(t *testing.T) {
	_, p := exerciseSpec(t)
	dirs := map[string]string{}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			dirs[i.ID] = "/private"
		}
	}
	f := &fakeExercise{state: map[string]string{}}
	report := ExerciseReport{}
	err := startWaves(context.Background(), f, p, dirs, func(ev exerciseEvent) error {
		if ev.Phase == "running-observed" {
			return errors.New("checkpoint write failed")
		}
		return nil
	}, &report)
	if err == nil || len(f.state) != 2 || report.CompletedWaves != 0 || !report.RecoveryReviewRequired {
		t.Fatal(report, err)
	}
}
