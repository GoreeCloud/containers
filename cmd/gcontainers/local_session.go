package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/stack"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func localSession(action string, args []string, out io.Writer) error {
	bin, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var report any
	switch action {
	case "run-managed-supervisor-local":
		if len(args) != 3 || args[2] != "--experimental" {
			return errors.New("usage: stack run-managed-supervisor-local PRIVATE_SERVICE_ADMISSION SHA256 --experimental")
		}
		signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		encoder := json.NewEncoder(out)
		return stack.RunManagedSupervisor(signalCtx, args[0], args[1], bin, func(ev stack.ContinuousEvent) error { return encoder.Encode(ev) })
	case "probe-health-local":
		if len(args) != 6 || args[5] != "--experimental" {
			return errors.New("usage: stack probe-health-local STACK SESSION RECEIPT_SHA INSTANCE_ID NSENTER_SHA --experimental")
		}
		spec, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewLocalHealth(ctx, spec, args[1], args[2], bin, args[3], args[4])
	case "review-listener-local":
		if len(args) != 4 {
			return errors.New("usage: stack review-listener-local SESSION RECEIPT_SHA INSTANCE_ID PORT")
		}
		port, err := strconv.Atoi(args[3])
		if err != nil {
			return errors.New("invalid TCP port")
		}
		report, e = stack.ReviewLocalListener(ctx, args[0], args[1], bin, args[2], port)
	case "review-confinement-local":
		if len(args) != 3 {
			return errors.New("usage: stack review-confinement-local STACK SESSION RECEIPT_SHA")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewLocalConfinement(ctx, s, args[1], args[2], bin)
	case "review-addresses-local":
		if len(args) != 9 {
			return errors.New("usage: stack review-addresses-local STACK POLICY POLICY_SHA NETWORK_PLAN_SHA DISCOVERY_SHA CIDR ADDRESS_PLAN_SHA SESSION RECEIPT_SHA")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewLocalAddresses(ctx, s, args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], bin)
	case "review-endpoints-local":
		if len(args) != 6 {
			return errors.New("usage: stack review-endpoints-local STACK POLICY POLICY_SHA NETWORK_PLAN_SHA SESSION RECEIPT_SHA")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewLocalEndpoints(ctx, s, args[1], args[2], args[3], args[4], args[5], bin)
	case "review-network-policy-local":
		if len(args) != 5 {
			return errors.New("usage: stack review-network-policy-local STACK POLICY POLICY_SHA SESSION RECEIPT_SHA")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewLocalNetworkPolicy(ctx, s, args[1], args[2], args[3], args[4], bin)
	case "review-network-local":
		if len(args) != 2 {
			return errors.New("usage: stack review-network-local SESSION RECEIPT_SHA")
		}
		report, e = stack.ReviewLocalNetwork(ctx, args[0], args[1], bin)
	case "watch-local":
		if len(args) != 4 {
			return errors.New("usage: stack watch-local SESSION RECEIPT_SHA SAMPLES INTERVAL_SECONDS")
		}
		samples, err := strconv.Atoi(args[2])
		if err != nil {
			return errors.New("invalid sample count")
		}
		seconds, err := strconv.Atoi(args[3])
		if err != nil || seconds < 1 || seconds > 10 {
			return errors.New("invalid interval")
		}
		watchCtx, stopWatch := context.WithTimeout(context.Background(), 6*time.Minute)
		defer stopWatch()
		return stack.WatchLocal(watchCtx, args[0], args[1], bin, samples, time.Duration(seconds)*time.Second, func(s stack.LocalWatchSample) error { return json.NewEncoder(out).Encode(s) })
	case "review-supervisor-checkpoint":
		if len(args) != 7 {
			return errors.New("usage: stack review-supervisor-checkpoint SPEC ADMISSION ADMISSION_SHA SESSION RECEIPT_SHA PRIVATE_LEASE_STORE CHECKPOINT_SHA")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.ReviewSupervisorCheckpoint(ctx, s, args[1], args[2], args[3], args[4], args[5], args[6], bin)
	case "supervise-continuous-local", "resume-supervisor-local":
		checkpoint := ""
		if action == "resume-supervisor-local" {
			if len(args) != 12 {
				return errors.New("usage: stack resume-supervisor-local (see help)")
			}
			checkpoint = args[7]
			if checkpoint == "" {
				return errors.New("exact supervisor checkpoint pin required")
			}
			args = append(append([]string{}, args[:7]...), args[8:]...)
		}
		if len(args) != 11 || args[10] != "--experimental" {
			return errors.New("usage: stack supervise-continuous-local (see help)")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		threshold, e1 := strconv.Atoi(args[7])
		seconds, e2 := strconv.Atoi(args[8])
		window, e3 := strconv.Atoi(args[9])
		if e1 != nil || e2 != nil || e3 != nil || threshold < 2 || threshold > 5 || seconds < 1 || seconds > 5 || window < 10 || window > 3600 {
			return errors.New("continuous supervision requires 2–5 samples, 1–5 second interval and 10–3600 second window")
		}
		signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		bounded, finish := context.WithTimeout(signalCtx, time.Duration(window)*time.Second)
		defer finish()
		encoder := json.NewEncoder(out)
		if action == "resume-supervisor-local" {
			return stack.ResumeContinuousLocal(bounded, s, args[1], args[2], args[3], args[4], args[5], bin, args[6], checkpoint, threshold, time.Duration(seconds)*time.Second, func(ev stack.ContinuousEvent) error { return encoder.Encode(ev) })
		}
		return stack.SuperviseContinuousLocal(bounded, s, args[1], args[2], args[3], args[4], args[5], bin, args[6], threshold, time.Duration(seconds)*time.Second, func(ev stack.ContinuousEvent) error { return encoder.Encode(ev) })
	case "supervise-local":
		if len(args) != 11 || args[10] != "--experimental" {
			return errors.New("usage: stack supervise-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE SESSION RECEIPT_SHA PRIVATE_LEASE_STORE SAMPLES THRESHOLD INTERVAL_SECONDS --experimental")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		samples, e1 := strconv.Atoi(args[7])
		threshold, e2 := strconv.Atoi(args[8])
		seconds, e3 := strconv.Atoi(args[9])
		if e1 != nil || e2 != nil || e3 != nil || seconds < 1 || seconds > 5 {
			return errors.New("invalid supervision limits")
		}
		report, e = stack.SuperviseLocal(ctx, s, args[1], args[2], args[3], args[4], args[5], bin, args[6], samples, threshold, time.Duration(seconds)*time.Second)
	case "restart-failed-local":
		if len(args) != 8 || args[7] != "--experimental" {
			return errors.New("usage: stack restart-failed-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE SESSION RECEIPT_SHA PRIVATE_LEASE_STORE --experimental")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.RestartFailedLocal(ctx, s, args[1], args[2], args[3], args[4], args[5], bin, args[6])
	case "start-local":
		if len(args) != 7 || args[6] != "--experimental" {
			return errors.New("usage: stack start-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE PRIVATE_PARENT PRIVATE_LEASE_STORE --experimental")
		}
		s, err := stack.Load(args[0])
		if err != nil {
			return err
		}
		report, e = stack.StartLocal(ctx, s, args[1], args[2], args[3], args[4], bin, args[5])
	case "review-prelaunch", "cancel-prelaunch":
		apply := action == "cancel-prelaunch"
		if (!apply && len(args) != 2) || (apply && (len(args) != 3 || args[2] != "--experimental")) {
			return errors.New("usage: stack review-prelaunch SESSION PRELAUNCH_SHA | stack cancel-prelaunch SESSION PRELAUNCH_SHA --experimental")
		}
		report, e = stack.RecoverPrelaunch(ctx, args[0], args[1], bin, apply)
	case "review-start", "finalize-start":
		apply := action == "finalize-start"
		if (!apply && len(args) != 2) || (apply && (len(args) != 3 || args[2] != "--experimental")) {
			return errors.New("usage: stack review-start SESSION RECEIPT_SHA | stack finalize-start SESSION RECEIPT_SHA --experimental")
		}
		report, e = stack.FinalizeLocalStart(ctx, args[0], args[1], bin, apply)
	case "review-cleanup", "release-cleanup":
		apply := action == "release-cleanup"
		if (!apply && len(args) != 2) || (apply && (len(args) != 3 || args[2] != "--experimental")) {
			return errors.New("usage: stack review-cleanup SESSION RECEIPT_SHA | stack release-cleanup SESSION RECEIPT_SHA --experimental")
		}
		report, e = stack.RecoverTerminalCleanup(ctx, args[0], args[1], bin, apply)
	case "review-stop":
		if len(args) != 2 {
			return errors.New("usage: stack review-stop SESSION RECEIPT_SHA")
		}
		report, e = stack.ReviewLocalStop(ctx, args[0], args[1], bin)
	case "status-local", "stop-local", "resume-stop":
		stop := action != "status-local"
		if !stop && len(args) != 2 || stop && (len(args) != 3 || args[2] != "--experimental") {
			return errors.New("usage: stack status-local SESSION RECEIPT_SHA | stack stop-local SESSION RECEIPT_SHA --experimental")
		}
		if action == "resume-stop" {
			report, e = stack.ResumeLocalStop(ctx, args[0], args[1], bin)
		} else {
			report, e = stack.ManageLocal(ctx, args[0], args[1], bin, stop)
		}
	default:
		return errors.New("unknown local session action")
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return errors.Join(e, err)
	}
	return e
}
