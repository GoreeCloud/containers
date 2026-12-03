package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/stack"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var fanoutWorkspacePattern = regexp.MustCompile("^gcontainers-smoke[.][A-Za-z0-9]{8}$")

func fanoutFixtureIDs(parent string) ([]string, error) {
	if filepath.Dir(parent) != "/tmp" || filepath.Clean(parent) != parent || !fanoutWorkspacePattern.MatchString(filepath.Base(parent)) {
		return nil, errors.New("invalid private fanout workspace")
	}
	digest := sha256.Sum256([]byte(parent))
	suffix := fmt.Sprintf("%x", digest[:8])
	ids := []string{}
	for _, role := range []string{"client", "server", "peer"} {
		id := "gc-fanout-" + suffix + "-" + role
		if e := engine.ValidateID(id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, nil
}
func relayFanout(args []string, out io.Writer) error {
	return errors.New("native fanout live qualification incomplete; execution disabled")
}

// Review-only candidate; do not enable until the failed fixture is resolved
// and the three-guest acceptance test passes.
func relayFanoutCandidate(args []string, out io.Writer) error {
	if len(args) != 8 || args[7] != "--experimental" {
		return errors.New("usage: relay-fanout-preview HELPER_SHA STACK POLICY POLICY_SHA NETWORK_SHA DISCOVERY_SHA RELAY_SHA --experimental")
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	parent := filepath.Dir(base)
	if filepath.Base(base) != "runtime" || filepath.Dir(parent) != "/tmp" || !strings.HasPrefix(filepath.Base(parent), "gcontainers-smoke.") || args[1] != filepath.Join(parent, "stack.json") || args[2] != filepath.Join(parent, "policy.json") {
		return errors.New("exact private fanout workspace required")
	}
	names := []string{"client", "bundle", "peer"}
	for _, p := range append([]string{parent, base}, filepath.Join(parent, names[0]), filepath.Join(parent, names[1]), filepath.Join(parent, names[2])) {
		real, e := filepath.EvalSymlinks(p)
		if e != nil || real != p {
			return errors.New("exact fixture paths required")
		}
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("private fixture directory required")
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return errors.New("fixture owner mismatch")
		}
	}
	s, e := stack.Load(args[1])
	if e != nil {
		return e
	}
	plan, e := stack.PlanInstances(s)
	if e != nil {
		return e
	}
	if plan.InstanceCount != 3 || len(s.Services) != 3 {
		return errors.New("exact three service fixture required")
	}
	logical := map[string]string{}
	for _, w := range plan.StartWaves {
		for _, i := range w.Instances {
			logical[i.Service] = i.ID
		}
	}
	for _, name := range []string{"client", "server", "peer"} {
		if logical[name] == "" {
			return errors.New("fixture service missing")
		}
	}
	rp, e := stack.CompileRelayPlan(s, args[2], args[3], args[4], args[5])
	if e != nil {
		return e
	}
	if len(rp.Routes) != 2 || rp.RelayPlanSHA256 != args[6] {
		return errors.New("exact independent fanout policy pin required")
	}
	routes := []engine.PolicyRelayEndpoint{}
	for _, name := range []string{"server", "peer"} {
		matches := 0
		for _, r := range rp.Routes {
			if r.ClientInstance == logical["client"] && r.TargetInstance == logical[name] && r.Service == name {
				routes = append(routes, engine.PolicyRelayEndpoint{Alias: r.Alias, Port: r.Port, Service: r.Service})
				matches++
			}
		}
		if matches != 1 {
			return errors.New("exact directed edge required")
		}
	}
	state, e := engine.PrepareStateRoot(base)
	if e != nil {
		return e
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		return e
	}
	rt, e := engine.New(bin, state, nil)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inv, e := rt.Inventory(ctx)
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != 3 {
		return errors.New("exact three guest inventory required")
	}
	bindings := []engine.InstanceBinding{}
	ids, e := fanoutFixtureIDs(parent)
	if e != nil {
		return e
	}
	for i, id := range ids {
		b, e := rt.CaptureBinding(ctx, id, filepath.Join(parent, names[i]))
		if e != nil {
			return e
		}
		bindings = append(bindings, b)
	}
	r, e := rt.RelayFanoutPreview(ctx, bindings[0], bindings[1:], routes, args[0])
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(struct {
		engine.FanoutReport
		PolicyRouteVerified bool   `json:"policyRouteVerified"`
		RelayPlanSHA256     string `json:"relayPlanSHA256"`
	}{r, true, rp.RelayPlanSHA256})
}
