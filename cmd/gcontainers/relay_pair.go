package main

import (
	"context"
	"encoding/json"
	"errors"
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

var relayFixtureWorkspace = regexp.MustCompile(`^gcontainers-smoke\.[A-Za-z0-9]{8}$`)

// Keep the exact fixed pair restriction; policy fixtures additionally bind IDs
// to the private workspace generation. Other callers retain the legacy pair.
func relayFixturePairMatches(parent, sourceID, targetID string, policy bool) bool {
	if !relayFixtureWorkspace.MatchString(filepath.Base(parent)) {
		return false
	}
	client, server := "gc-pair-client", "gc-pair-server"
	if policy {
		suffix := strings.ToLower(strings.TrimPrefix(filepath.Base(parent), "gcontainers-smoke."))
		client += "-" + suffix
		server += "-" + suffix
	}
	return sourceID == client && targetID == server
}

func relayPair(args []string, out io.Writer) error {
	return relayPairWithPolicy(args, out, false)
}
func relayPairWithPolicy(args []string, out io.Writer, policy bool) error {
	connections := 1
	if policy && len(args) == 13 && args[11] == "--two-connections" && args[12] == "--experimental" {
		connections = 2
		args = append(append([]string(nil), args[:11]...), args[12])
	}

	if (!policy && (len(args) != 6 || args[5] != "--experimental")) || (policy && (len(args) != 12 || args[11] != "--experimental")) {
		return errors.New("usage: relay-pair-preview SOURCE_ID SOURCE_BUNDLE TARGET_ID TARGET_BUNDLE HELPER_SHA --experimental")
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	parent := filepath.Dir(base)
	if filepath.Base(base) != "runtime" || filepath.Dir(parent) != "/tmp" || !strings.HasPrefix(filepath.Base(parent), "gcontainers-smoke.") || filepath.Dir(args[1]) != parent || filepath.Dir(args[3]) != parent {
		return errors.New("dedicated fixture workspace required")
	}
	for _, p := range []string{base, parent, args[1], args[3]} {
		real, e := filepath.EvalSymlinks(p)
		if e != nil || real != p {
			return errors.New("exact fixture paths required")
		}
	}
	if !relayFixturePairMatches(parent, args[0], args[2], policy) || args[1] != filepath.Join(parent, "client") || args[3] != filepath.Join(parent, "bundle") {
		return errors.New("fixed synthetic pair required")
	}
	for _, p := range []string{parent, base, args[1], args[3]} {
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("private fixture directory required")
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return errors.New("fixture owner mismatch")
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
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != 2 {
		return errors.New("exact two guest inventory required")
	}
	a, e := rt.CaptureBinding(ctx, args[0], args[1])
	if e != nil {
		return e
	}
	b, e := rt.CaptureBinding(ctx, args[2], args[3])
	if e != nil {
		return e
	}
	var r engine.PairRelayReport
	if policy {
		// Exactly two logical services mapped to the exact workspace-bound synthetic runtime IDs.
		// Independent policy/network/discovery/relay pins bind the selected route.
		s, e := stack.Load(args[5])
		if e != nil {
			return e
		}
		plan, e := stack.PlanInstances(s)
		if e != nil {
			return e
		}
		if plan.InstanceCount != 2 || len(s.Services) != 2 {
			return errors.New("two logical fixture services required")
		}
		var caller, target string
		for _, w := range plan.StartWaves {
			for _, i := range w.Instances {
				switch i.Service {
				case "client":
					caller = i.ID
				case "server":
					target = i.ID
				}
			}
		}
		rp, e := stack.CompileRelayPlan(s, args[6], args[7], args[8], args[9])
		if e != nil {
			return e
		}
		if len(rp.Routes) != 1 || caller == "" || target == "" {
			return errors.New("exactly one directed fixture policy edge required")
		}
		edge, e := stack.SelectRelayRoute(s, args[6], args[7], args[8], args[9], args[10], caller, target, rp.Routes[0].Port)
		if e != nil {
			return e
		}
		r, e = rt.RelayPolicyPairPreview(ctx, a, b, args[4], engine.PolicyRelayEndpoint{Alias: edge.Alias, Port: edge.Port, Service: edge.Service, Connections: connections})
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(struct {
			engine.PairRelayReport
			PolicyRouteVerified  bool   `json:"policyRouteVerified"`
			RelayPlanSHA256      string `json:"relayPlanSHA256"`
			ConnectionsCompleted int    `json:"connectionsCompleted"`
		}{r, true, rp.RelayPlanSHA256, connections})
	}
	r, e = rt.RelayPairPreview(ctx, a, b, args[4])
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(r)
}
