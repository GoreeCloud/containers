package stack

import (
	"encoding/json"
	"github.com/GoreeCloud/containers/internal/engine"
	"strings"
	"testing"
)

func TestAuditExactEventPrefix(t *testing.T) {
	_, p := exerciseSpec(t)
	events := expectedExerciseEvents(p)
	render := func(events []exerciseEvent) []byte {
		var lines []string
		for _, v := range events {
			b, _ := json.Marshal(v)
			lines = append(lines, string(b))
		}
		return []byte(strings.Join(lines, "\n") + "\n")
	}
	for n := 1; n <= len(events); n++ {
		phase, count, e := auditEvents(render(events[:n]), p)
		if e != nil || count != n || phase != events[n-1].Phase {
			t.Fatal(phase, count, e)
		}
	}
	persistent := append(append([]exerciseEvent{}, events...), exerciseEvent{Phase: "persistent-running-verified"})
	if phase, _, e := auditEvents(render(persistent), p); e != nil || phase != "persistent-running-verified" {
		t.Fatal(phase, e)
	}
	wrong := append([]exerciseEvent{}, events...)
	wrong[2].Phase = "running-observed"
	if _, _, e := auditEvents(render(wrong), p); e == nil {
		t.Fatal("skipped phase accepted")
	}
	raw := render(events)
	if _, _, e := auditEvents(raw[:len(raw)-1], p); e == nil {
		t.Fatal("partial record accepted")
	}
}

func TestPartialLaunchContradictions(t *testing.T) {
	_, p := exerciseSpec(t)
	ids := map[string]string{}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			ids[i.ID] = i.ID
		}
	}
	first := p.StartWaves[0].Instances[0].ID
	inv := engine.InventoryReport{Entries: []engine.InventoryEntry{{ID: first, Status: "running"}}}
	a, b, c := assessLaunchPrefix(p, ids, 2, false, inv)
	if a != 1 || b != 0 || c != 1 {
		t.Fatal(a, b, c)
	}
	a, b, c = assessLaunchPrefix(p, ids, 4, false, engine.InventoryReport{})
	if a != 0 || b != len(p.StartWaves[0].Instances) || c != 0 {
		t.Fatal(a, b, c)
	}
	a, b, c = assessLaunchPrefix(p, ids, 5, false, inv)
	if a != 0 || c != 0 || b != len(p.StartWaves[0].Instances)-1 {
		t.Fatal(a, b, c)
	}
}
