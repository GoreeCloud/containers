package stack

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/health"
	"sort"
	"time"
)

func waveDependencyIDs(w InstanceWave) []string {
	seen := map[string]bool{}
	for _, i := range w.Instances {
		for _, id := range i.Requires {
			seen[id] = true
		}
	}
	result := make([]string, 0, len(seen))
	for id := range seen {
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}

// Every required replica must have an explicitly admitted health profile.
// Do not silently reduce readiness to process liveness.
func dependencyHealthProfiles(p InstancePlan) (map[string]HTTPHealth, error) {
	result := map[string]HTTPHealth{}
	known := map[string]*HTTPHealth{}
	for _, w := range p.StartWaves {
		for _, id := range waveDependencyIDs(w) {
			h, ok := known[id]
			if !ok || h == nil || h.validate() != nil {
				return nil, errors.New("every required instance needs a pinned HTTP health profile")
			}
			result[id] = *h
		}
		for _, i := range w.Instances {
			known[i.ID] = i.HTTPHealth
		}
	}
	if len(result) == 0 {
		return nil, errors.New("dependency health requires at least one dependency")
	}
	return result, nil
}

type dependencyHealthRuntime interface {
	CaptureBinding(context.Context, string, string) (engine.InstanceBinding, error)
	ObserveBoundListener(context.Context, engine.InstanceBinding, int) (bool, error)
	ProbeBoundHTTP(context.Context, engine.InstanceBinding, engine.HealthRequest) (health.Observation, error)
	CheckBinding(context.Context, engine.InstanceBinding) (string, error)
}

// A bounded positive observation is required for each unique dependency.
// Only a completely observed absent listener or valid negative HTTP response
// may be retried. An unavailable or changed binding always stops the gate.
func probeDependencyHealth(ctx context.Context, r dependencyHealthRuntime, profiles map[string]HTTPHealth, ids, dirs map[string]string, deps []string, helper string) (int, error) {
	negatives := 0
	if ctx == nil || r == nil || len(deps) < 1 || len(deps) > 4 || !imagePattern.MatchString(helper) {
		return 0, errors.New("invalid dependency health gate")
	}
	bindings := make([]engine.InstanceBinding, 0, len(deps))
	for _, id := range deps {
		h, ok := profiles[id]
		if !ok || h.validate() != nil || ids[id] == "" || dirs[id] == "" {
			return negatives, errors.New("dependency health profile unavailable")
		}
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		b, err := r.CaptureBinding(c, ids[id], dirs[id])
		if err != nil {
			cancel()
			return negatives, err
		}
		ready := false
		for n := 0; n < 3; n++ {
			if err = c.Err(); err != nil {
				cancel()
				return negatives, err
			}
			listener, err := r.ObserveBoundListener(c, b, h.Port)
			if err != nil {
				cancel()
				return negatives, err
			}
			if listener {
				obs, err := r.ProbeBoundHTTP(c, b, engine.HealthRequest{Port: h.Port, Path: h.Path, BodySHA256: h.BodySHA256, TimeoutMS: h.TimeoutMS, HelperSHA256: helper})
				if err != nil {
					cancel()
					return negatives, err
				}
				if obs.ResponseVerified {
					ready = true
					break
				}
				negatives++
			}
			if n < 2 {
				timer := time.NewTimer(200 * time.Millisecond)
				select {
				case <-c.Done():
					timer.Stop()
					cancel()
					return negatives, c.Err()
				case <-timer.C:
				}
			}
		}
		expired := c.Err()
		cancel()
		if expired != nil || !ready {
			return negatives, errors.New("required dependency did not return verified readiness")
		}
		bindings = append(bindings, b)
	}
	for _, b := range bindings {
		state, err := r.CheckBinding(ctx, b)
		if err != nil || state != "running" {
			return negatives, errors.New("dependency binding changed after readiness")
		}
	}
	return negatives, ctx.Err()
}

// Persistent readiness must use the original completed-wave generation,
// never a newly captured replacement.
type originalHealthRuntime struct {
	dependencyHealthRuntime
	bindings map[string]engine.InstanceBinding
}

func (r originalHealthRuntime) CaptureBinding(ctx context.Context, id, dir string) (engine.InstanceBinding, error) {
	for _, b := range r.bindings {
		if b.ID == id && b.Bundle == dir {
			state, e := r.CheckBinding(ctx, b)
			if e != nil || state != "running" {
				return engine.InstanceBinding{}, errors.New("original dependency no longer running")
			}
			return b, nil
		}
	}
	return engine.InstanceBinding{}, errors.New("original dependency binding unavailable")
}
