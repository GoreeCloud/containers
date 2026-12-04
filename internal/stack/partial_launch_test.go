package stack

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/GoreeCloud/containers/internal/engine"
)

func TestPartialLaunchExactBoundaries(t *testing.T) {
	_, p := exerciseSpec(t)
	for _, gated := range []bool{false, true} {
		var raw []byte
		count := 0
		for _, ev := range expectedExerciseEventsWithHealth(p, gated) {
			b, _ := json.Marshal(ev)
			raw = append(raw, b...)
			raw = append(raw, '\n')
			if ev.Phase == "running-observed" {
				count++
			}
			err := partialBoundary(raw, p, gated, count)
			if (err == nil) != (ev.Phase == "running-observed" || (gated && ev.Phase == "dependency-health-observed")) {
				t.Fatalf("phase %s: %v", ev.Phase, err)
			}
			if ev.Phase == "running-observed" && partialBoundary(raw, p, gated, count+1) == nil {
				t.Fatal("wrong count accepted")
			}
		}
	}
}
func TestPartialLaunchCheckpointOriginalPins(t *testing.T) {
	_, p := exerciseSpec(t)
	w := p.StartWaves[0]
	pre := "sha256:" + strings.Repeat("a", 64)
	initial := "sha256:" + strings.Repeat("b", 64)
	receipt := initialSessionReceipt{RuntimeIDs: map[string]string{}, Bundles: map[string]string{}}
	rec := launchCheckpoint{Version: 1, Wave: w.Number, PrelaunchSHA256: pre, InitialReceiptSHA256: initial, Bindings: map[string]engine.InstanceBinding{}}
	for _, i := range w.Instances {
		receipt.RuntimeIDs[i.ID] = i.ID
		receipt.Bundles[i.ID] = "/private/" + i.ID
		rec.Bindings[i.ID] = engine.InstanceBinding{ID: i.ID, Bundle: receipt.Bundles[i.ID], ProcessPID: 10, MetadataInode: 42, BootSHA256: pre, ProcessSHA256: initial}
	}
	raw, _ := json.Marshal(rec)
	pin := digestBytes(raw)
	if _, e := parsePartialWave(raw, pin, pre, initial, "", w, receipt); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []struct{ pin, pre, initial, previous string }{{pre, pre, initial, ""}, {pin, initial, initial, ""}, {pin, pre, pre, ""}, {pin, pre, initial, pre}} {
		if _, e := parsePartialWave(raw, bad.pin, bad.pre, bad.initial, bad.previous, w, receipt); e == nil {
			t.Fatal("wrong checkpoint input accepted")
		}
	}
	first := w.Instances[0].ID
	b := rec.Bindings[first]
	b.ProcessPID = 0
	rec.Bindings[first] = b
	raw, _ = json.Marshal(rec)
	if _, e := parsePartialWave(raw, digestBytes(raw), pre, initial, "", w, receipt); e == nil {
		t.Fatal("unbound process accepted")
	}
}

type partialFixture struct {
	inv           engine.InventoryReport
	changed, fail bool
	calls         int
}

func (f *partialFixture) Inventory(context.Context) (engine.InventoryReport, error) {
	f.calls++
	r := f.inv
	if f.changed && f.calls > 1 {
		r.Entries = nil
	}
	return r, nil
}
func (f *partialFixture) CheckBinding(_ context.Context, b engine.InstanceBinding) (string, error) {
	if f.fail {
		return "", errors.New("changed generation")
	}
	for _, x := range f.inv.Entries {
		if x.ID == b.ID {
			return x.Status, nil
		}
	}
	return "", errors.New("absent")
}
func TestPartialLaunchInventoryRefusals(t *testing.T) {
	bindings := map[string]engine.InstanceBinding{"logical": {ID: "original"}}
	entry := engine.InventoryEntry{ID: "original", MetadataPresent: true, Status: "running"}
	ctx := context.Background()
	for _, test := range []struct {
		name                       string
		entries                    []engine.InventoryEntry
		pending, changed, fail, ok bool
	}{{"running", []engine.InventoryEntry{entry}, false, false, false, true}, {"missing", nil, false, false, false, false}, {"pending", []engine.InventoryEntry{entry}, true, false, false, false}, {"changed", []engine.InventoryEntry{entry}, false, true, false, false}, {"generation", []engine.InventoryEntry{entry}, false, false, true, false}, {"unknown", []engine.InventoryEntry{{ID: "other", MetadataPresent: true, Status: "running"}}, false, false, false, false}, {"created", []engine.InventoryEntry{{ID: "original", MetadataPresent: true, Status: "created"}}, false, false, false, false}} {
		t.Run(test.name, func(t *testing.T) {
			f := &partialFixture{inv: engine.InventoryReport{Entries: test.entries, RecoveryRequired: test.pending}, changed: test.changed, fail: test.fail}
			r, s, e := observePartial(ctx, f, bindings)
			if (e == nil) != test.ok || test.ok && (r != 1 || s != 0) {
				t.Fatal(r, s, e)
			}
		})
	}
	f := &partialFixture{inv: engine.InventoryReport{Entries: []engine.InventoryEntry{{ID: "original", MetadataPresent: true, Status: "stopped"}}}}
	r, s, e := observePartial(ctx, f, bindings)
	if e != nil || r != 0 || s != 1 {
		t.Fatal(r, s, e)
	}
}
