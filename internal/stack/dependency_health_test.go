package stack

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/health"
	"strings"
	"testing"
)

func TestDependencyHealthAdmissionAndWaveRefusal(t *testing.T) {
	s, p := exerciseSpec(t)
	if _, err := dependencyHealthProfiles(p); err == nil {
		t.Fatal("missing profiles accepted")
	}
	s.Services[0].HTTPHealth = &HTTPHealth{Port: 15432, Path: "/ready", BodySHA256: "sha256:" + strings.Repeat("b", 64), TimeoutMS: 2000}
	p, err := PlanInstances(s)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := dependencyHealthProfiles(p)
	if err != nil || len(profiles) != 2 {
		t.Fatal(profiles, err)
	}
	a := ExerciseAdmission{PlanSHA256: p.PlanSHA256, DependencyHealthHelperSHA256: "sha256:" + strings.Repeat("a", 64)}
	dirs := map[string]string{}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			dirs[i.ID] = "/private"
			a.Instances = append(a.Instances, ExerciseInput{ID: i.ID, ManifestSize: 100, ConfigFile: "/private/config.json", ConfigSHA256: "sha256:" + strings.Repeat("c", 64), EntrypointSHA256: "sha256:" + strings.Repeat("d", 64)})
		}
	}
	raw, _ := json.Marshal(a)
	if _, _, err := parseExercise(s, raw, digestBytes(raw)); err != nil {
		t.Fatal(err)
	}
	a.DependencyHealthHelperSHA256 = "invalid"
	raw, _ = json.Marshal(a)
	if _, _, err := parseExercise(s, raw, digestBytes(raw)); err == nil {
		t.Fatal("bad pin admitted")
	}
	for _, allow := range []bool{false, true} {
		f := &fakeExercise{state: map[string]string{}}
		report := ExerciseReport{}
		events := []exerciseEvent{}
		gate := func(_ context.Context, deps []string) (int, error) {
			if len(deps) != 2 || len(f.state) != 2 {
				t.Fatal("invalid dependency census")
			}
			for _, id := range deps {
				if f.state[id] != "running" {
					t.Fatal("dependency not running")
				}
			}
			if !allow {
				return 1, errors.New("negative response")
			}
			return 2, nil
		}
		err := startWavesWithHealth(context.Background(), f, p, dirs, func(v exerciseEvent) error { events = append(events, v); return nil }, &report, gate)
		if !allow {
			if err == nil || len(f.state) != 2 || report.DependencyHealthVerified || report.CompletedWaves != 1 || len(events) != 4 || !report.RecoveryReviewRequired {
				t.Fatal(report, err, events)
			}
			continue
		}
		if err != nil || !report.DependencyHealthVerified || report.DependencyHealthChecks != 2 || report.DependencyHealthNegativeResponses != 2 || len(f.state) != 3 {
			t.Fatal(report, err)
		}
		if events[4].Phase != "dependency-health-observed" || events[5].Phase != "create-intent" {
			t.Fatal(events)
		}
		prefix := append([]exerciseEvent{{Phase: "session-created"}, {Phase: "all-bundles-prepared"}}, events...)
		render := func(es []exerciseEvent) []byte {
			var raw []byte
			for _, e := range es {
				b, _ := json.Marshal(e)
				raw = append(raw, b...)
				raw = append(raw, '\n')
			}
			return raw
		}
		if _, _, err := auditEventsWithHealth(render(prefix), p, true); err != nil {
			t.Fatal(err)
		}
		if _, _, err := auditEventsWithHealth(render(append(prefix[:6:6], prefix[7:]...)), p, true); err == nil {
			t.Fatal("missing gate accepted")
		}
		if _, _, err := auditEvents(render(prefix), p); err == nil {
			t.Fatal("unexpected gate accepted in legacy admission")
		}
	}
}

type dependencyFixture struct {
	probes     int
	unknown    bool
	changed    bool
	neverReady bool
}

func (f *dependencyFixture) CaptureBinding(_ context.Context, id, dir string) (engine.InstanceBinding, error) {
	return engine.InstanceBinding{ID: id, Bundle: dir}, nil
}
func (f *dependencyFixture) ObserveBoundListener(context.Context, engine.InstanceBinding, int) (bool, error) {
	return true, nil
}
func (f *dependencyFixture) ProbeBoundHTTP(context.Context, engine.InstanceBinding, engine.HealthRequest) (health.Observation, error) {
	f.probes++
	if f.unknown {
		return health.Observation{}, errors.New("unavailable")
	}
	if f.neverReady || f.probes == 1 {
		return health.Observation{StatusMatched: true}, nil
	}
	return health.Observation{ResponseVerified: true, StatusMatched: true, BodyMatched: true}, nil
}
func (f *dependencyFixture) CheckBinding(context.Context, engine.InstanceBinding) (string, error) {
	if f.changed {
		return "stopped", nil
	}
	return "running", nil
}
func TestDependencyHealthProbeBounded(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	profiles := map[string]HTTPHealth{"d": {Port: 15432, Path: "/ready", BodySHA256: pin, TimeoutMS: 2000}}
	for _, f := range []*dependencyFixture{{}, {unknown: true}, {changed: true}, {neverReady: true}} {
		n, err := probeDependencyHealth(context.Background(), f, profiles, map[string]string{"d": "runtime"}, map[string]string{"d": "/private"}, []string{"d"}, pin)
		switch {
		case f.unknown:
			if err == nil || n != 0 || f.probes != 1 {
				t.Fatal(n, err, f)
			}
		case f.neverReady:
			if err == nil || n != 3 || f.probes != 3 {
				t.Fatal(n, err, f)
			}
		case f.changed:
			if err == nil || n != 1 || f.probes != 2 {
				t.Fatal(n, err, f)
			}
		default:
			if err != nil || n != 1 || f.probes != 2 {
				t.Fatal(n, err, f)
			}
		}
	}
}

func TestOriginalHealthRuntimeRefusesReplacement(t *testing.T) {
	b := engine.InstanceBinding{ID: "original", Bundle: "/private", ProcessPID: 42}
	f := &dependencyFixture{}
	r := originalHealthRuntime{dependencyHealthRuntime: f, bindings: map[string]engine.InstanceBinding{"logical": b}}
	got, err := r.CaptureBinding(context.Background(), b.ID, b.Bundle)
	if err != nil || got != b {
		t.Fatal(got, err)
	}
	if _, err = r.CaptureBinding(context.Background(), "replacement", b.Bundle); err == nil {
		t.Fatal("replacement accepted")
	}
	if _, err = r.CaptureBinding(context.Background(), b.ID, "/other"); err == nil {
		t.Fatal("replacement bundle accepted")
	}
	f.changed = true
	if _, err = r.CaptureBinding(context.Background(), b.ID, b.Bundle); err == nil {
		t.Fatal("changed generation accepted")
	}
}
