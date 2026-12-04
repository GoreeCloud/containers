package stack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var localSessionName = regexp.MustCompile("^stack-exercise-[0-9]+$")
var localRuntimeName = regexp.MustCompile("^gc-ex-[a-f0-9]{40}$")

type localLease struct {
	root     *os.Root
	lock     *os.File
	parent   string
	identity os.FileInfo
	lockName string
}

func acquireLocalLease(ctx context.Context, parent string) (*localLease, error) {
	return acquireNamedLocalLease(ctx, parent, "local-session.lock", false)
}
func acquireSupervisorLease(ctx context.Context, parent string) (*localLease, error) {
	return acquireNamedLocalLease(ctx, parent, "local-supervisor.lock", true)
}
func acquireNamedLocalLease(ctx context.Context, parent, name string, immediate bool) (*localLease, error) {
	if name != "local-session.lock" && name != "local-supervisor.lock" && name != "catalog-grant.lock" {
		return nil, errors.New("invalid local lease kind")
	}
	if ctx == nil || os.Geteuid() == 0 {
		return nil, errors.New("nonroot context required")
	}
	i, e := privateExerciseDir(parent)
	if e != nil {
		return nil, e
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return nil, e
	}
	l := &localLease{root: root, parent: parent, identity: i, lockName: name}
	f, e := root.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		root.Close()
		return nil, e
	}
	l.lock = f
	info, e := f.Stat()
	if e != nil || !privateRecord(info, 0600) {
		l.close()
		return nil, errors.New("unsafe session lock")
	}
	for {
		if e = ctx.Err(); e != nil {
			l.close()
			return nil, e
		}
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if immediate && e == syscall.EWOULDBLOCK {
			l.close()
			if name == "catalog-grant.lock" {
				return nil, errors.New("another catalog grant holds the parent lease")
			}
			return nil, errors.New("another local supervisor holds the parent lease")
		}
		if e != syscall.EWOULDBLOCK {
			l.close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			l.close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if e = l.check(); e != nil {
		l.close()
		return nil, e
	}
	return l, nil
}
func privateRecord(i os.FileInfo, mode os.FileMode) bool {
	if i == nil || !i.Mode().IsRegular() || i.Mode().Perm() != mode || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}
func (l *localLease) close() {
	if l.lock != nil {
		l.lock.Close()
	}
	l.root.Close()
}
func (l *localLease) check() error {
	i, e := privateExerciseDir(l.parent)
	if e != nil || !os.SameFile(i, l.identity) {
		return errors.New("session parent replaced")
	}
	j, e := l.root.Stat(".")
	if e != nil || !os.SameFile(i, j) {
		return errors.New("session parent anchor mismatch")
	}
	a, e := l.root.Lstat(l.lockName)
	if e != nil || !privateRecord(a, 0600) {
		return errors.New("session lock replaced")
	}
	b, e := l.lock.Stat()
	if e != nil || !os.SameFile(a, b) {
		return errors.New("session lock identity changed")
	}
	return nil
}
func syncDirectory(r *os.Root) error {
	f, e := r.Open(".")
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}
func (l *localLease) requireVacant() error {
	if e := l.check(); e != nil {
		return e
	}
	if _, e := l.root.Lstat("active-session"); !os.IsNotExist(e) {
		return errors.New("active or uncertain local session; review required")
	}
	return nil
}
func (l *localLease) reserve(session string) error {
	if !localSessionName.MatchString(session) {
		return errors.New("invalid session directory name")
	}
	if e := l.requireVacant(); e != nil {
		return e
	}
	f, e := l.root.OpenFile("active-session", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(session + "\n")
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	if e = syncDirectory(l.root); e != nil {
		return e
	}
	return l.checkActive(session)
}

// samePrivateRecord detects replacement and same-content rewrites with restored
// mtime using Linux ctime. This is a cooperative observation, not atomicity.
func samePrivateRecord(a, b os.FileInfo) bool {
	if !privateRecord(a, 0600) || !privateRecord(b, 0600) || !os.SameFile(a, b) || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctim == y.Ctim
}

func readPrivateRecord(r *os.Root, name string, max int64) ([]byte, os.FileInfo, error) {
	i, e := r.Lstat(name)
	if e != nil || !privateRecord(i, 0600) || i.Size() <= 0 || i.Size() > max {
		return nil, nil, errors.New("invalid private session record")
	}
	f, e := regularinput.Open(r, name, i)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) != i.Size() {
		return nil, nil, errors.New("session record changed")
	}
	opened, e := f.Stat()
	if e != nil || !samePrivateRecord(i, opened) {
		return nil, nil, errors.New("private session record changed during read")
	}
	current, e := r.Lstat(name)
	if e != nil || !samePrivateRecord(i, current) {
		return nil, nil, errors.New("private session record pathname changed")
	}
	return b, i, nil
}
func (l *localLease) checkActive(session string) error {
	if e := l.check(); e != nil {
		return e
	}
	raw, _, e := readPrivateRecord(l.root, "active-session", 128)
	if e != nil || string(raw) != session+"\n" {
		return errors.New("active session binding mismatch")
	}
	return nil
}
func (l *localLease) release(session string) error {
	if e := l.checkActive(session); e != nil {
		return e
	}
	if e := l.root.Remove("active-session"); e != nil {
		return e
	}
	return syncDirectory(l.root)
}

type localReceipt struct {
	Version         int                               `json:"version"`
	Session         string                            `json:"session"`
	PlanSHA256      string                            `json:"planSHA256"`
	AdmissionSHA256 string                            `json:"admissionSHA256"`
	Mapping         mappingReference                  `json:"mapping"`
	StopWaves       [][]string                        `json:"stopWaves"`
	HealthWaves     [][]string                        `json:"healthWaves,omitempty"`
	Bindings        map[string]engine.InstanceBinding `json:"bindings"`
}

func writeLocalReceipt(root *os.Root, r localReceipt) (string, error) {
	raw, e := json.Marshal(r)
	if e != nil {
		return "", e
	}
	f, e := root.OpenFile("local-receipt.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return "", e
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return "", e
	}
	if e = syncDirectory(root); e != nil {
		return "", e
	}
	return digestBytes(raw), nil
}
func parseLocalReceipt(raw []byte, pin, session, dir string) (localReceipt, error) {
	var r localReceipt
	if len(raw) > 64<<10 || !imagePattern.MatchString(pin) || digestBytes(raw) != pin {
		return r, errors.New("local receipt pin mismatch")
	}
	if e := rejectDuplicate(raw); e != nil {
		return r, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&r); e != nil {
		return r, e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return r, errors.New("trailing local receipt")
	}
	if r.Version != 1 || !validMappingReference(r.Mapping) || r.Session != session || !localSessionName.MatchString(session) || !imagePattern.MatchString(r.PlanSHA256) || !imagePattern.MatchString(r.AdmissionSHA256) || len(r.Bindings) < 1 || len(r.Bindings) > 4 || len(r.StopWaves) < 1 || len(r.StopWaves) > 4 {
		return r, errors.New("invalid local receipt")
	}
	seen := map[string]bool{}
	runtimeIDs := map[string]bool{}
	for _, w := range r.StopWaves {
		if len(w) == 0 || len(w) > 4 {
			return r, errors.New("invalid stop wave")
		}
		for _, id := range w {
			b, ok := r.Bindings[id]
			if !ok || seen[id] || engine.ValidateID(id) != nil || !localRuntimeName.MatchString(b.ID) || runtimeIDs[b.ID] || !imagePattern.MatchString(b.ProcessSHA256) || !imagePattern.MatchString(b.BootSHA256) || b.ProcessPID <= 0 || b.MetadataInode == 0 || filepath.Dir(b.Bundle) != filepath.Join(dir, "bundles") || filepath.Clean(b.Bundle) != b.Bundle {
				return r, errors.New("invalid bound instance receipt")
			}
			seen[id] = true
			runtimeIDs[b.ID] = true
		}
	}
	if len(seen) != len(r.Bindings) {
		return r, errors.New("incomplete local receipt")
	}
	if _, e := persistentEventPlan(r); e != nil {
		return r, e
	}
	return r, nil
}

// failureSetKey is local-only observation evidence, never a public identifier.
// The receipt pin binds the sorted exact failed runtime IDs to one generation.
func failureSetKey(receipt string, ids []string) string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(receipt+"\x00"+strings.Join(sorted, "\x00"))))
}

type LocalSessionReport struct {
	stoppedSetKey                       string
	SupervisorCheckpointSHA256          string `json:"supervisorCheckpointSHA256,omitempty"`
	HealthObservationComplete           bool   `json:"healthObservationComplete"`
	DistinctNetworkNamespacesObserved   int    `json:"distinctNetworkNamespacesObserved"`
	ListenerObservationComplete         bool   `json:"listenerObservationComplete"`
	LoopbackListenerObserved            bool   `json:"loopbackListenerObserved"`
	ConfinementInstancesObserved        int    `json:"confinementInstancesObserved"`
	ConfinementObservationComplete      bool   `json:"confinementObservationComplete"`
	NetworkPolicyMatched                bool   `json:"networkPolicyMatched"`
	NetworkPlanSHA256                   string `json:"networkPlanSHA256,omitempty"`
	ProposedConnections                 int    `json:"proposedConnections"`
	EndpointObservationComplete         bool   `json:"endpointObservationComplete"`
	ProposedEndpoints                   int    `json:"proposedEndpoints"`
	ObservedListeningEndpoints          int    `json:"observedListeningEndpoints"`
	MissingListeningEndpoints           int    `json:"missingListeningEndpoints"`
	EndpointAvailabilityVerified        bool   `json:"endpointAvailabilityVerified"`
	AddressPlanSHA256                   string `json:"addressPlanSHA256,omitempty"`
	LocalIPv4OverlapObservationComplete bool   `json:"localIPv4OverlapObservationComplete,omitempty"`
	LocalIPv4OverlapFound               bool   `json:"localIPv4OverlapFound,omitempty"`
	NetworkInterfacesObserved           int    `json:"networkInterfacesObserved"`
	LoopbackOnlyInstances               int    `json:"loopbackOnlyInstances"`
	NetworkObservationComplete          bool   `json:"networkObservationComplete"`
	NetworkEnforced                     bool   `json:"networkEnforced"`
	ReadOnly                            bool   `json:"readOnly"`
	StopResumeChecksPassed              bool   `json:"stopResumeChecksPassed"`
	StartFinalizationChecksPassed       bool   `json:"startFinalizationChecksPassed"`
	StartFinalized                      bool   `json:"startFinalized"`
	ReceiptSHA256                       string `json:"receiptSHA256"`
	Expected                            int    `json:"expected"`
	Running                             int    `json:"running"`
	Stopped                             int    `json:"stopped"`
	Pending                             bool   `json:"pending"`
	BindingsObserved                    bool   `json:"bindingsObserved"`
	MissingProcessAbsent                int    `json:"missingProcessAbsent"`
	CleanupVerified                     bool   `json:"cleanupVerified"`
	RecoveryReviewRequired              bool   `json:"recoveryReviewRequired"`
	TerminalCleanupChecksPassed         bool   `json:"terminalCleanupChecksPassed"`
	HealthVerified                      bool   `json:"healthVerified"`
	DeploymentAuthorized                bool   `json:"deploymentAuthorized"`
}

// LaunchEvidence contains only independently retainable original pins, not
// guest processes, credentials, or a claim of recovery authority.
type LaunchEvidence struct {
	Phase   string `json:"phase"`
	Session string `json:"session"`
	Pin     string `json:"pin"`
	Wave    int    `json:"wave,omitempty"`
}

// StartLocalWithEvidence reports persisted original pins before proceeding.
// The callback must acknowledge retention, or the controller returns without
// the next mutation. Only exact completed boundaries are recoverable.
func StartLocalWithEvidence(ctx context.Context, s Spec, admission, pin, store, parent, binary, mappingStore string, observe func(LaunchEvidence) error) (ExerciseReport, error) {
	if observe == nil {
		return ExerciseReport{}, errors.New("independent evidence observer required")
	}
	return runExerciseWithEvidence(ctx, s, admission, pin, store, parent, binary, true, mappingStore, nil, observe)
}

func StartLocal(ctx context.Context, s Spec, admission, pin, store, parent, binary, mappingStore string) (ExerciseReport, error) {
	return runExercise(ctx, s, admission, pin, store, parent, binary, true, mappingStore)
}

// validatePersistentEvents reconstructs the exact startup sequence from the
// independently pinned receipt. Stop waves retain the order within each
// corresponding start wave; only the order of waves is reversed.
func validatePersistentEvents(raw []byte, rec localReceipt) error {
	return validatePersistentPhase(raw, rec, false)
}

func persistentEventPlan(rec localReceipt) (InstancePlan, error) {
	p := InstancePlan{}
	if len(rec.HealthWaves) != 0 && len(rec.HealthWaves) != len(rec.StopWaves) {
		return p, errors.New("invalid health wave count")
	}
	prior := map[string]bool{}
	checks := 0
	for n := len(rec.StopWaves) - 1; n >= 0; n-- {
		w := InstanceWave{Number: len(p.StartWaves)}
		for _, id := range rec.StopWaves[n] {
			w.Instances = append(w.Instances, Instance{ID: id})
		}
		if len(rec.HealthWaves) != 0 {
			deps := rec.HealthWaves[w.Number]
			if len(deps) > 4 || len(w.Instances) == 0 {
				return p, errors.New("invalid health wave")
			}
			for i, id := range deps {
				if !prior[id] || (i > 0 && deps[i-1] >= id) {
					return p, errors.New("invalid health dependency order")
				}
			}
			w.Instances[0].Requires = append([]string(nil), deps...)
			checks += len(deps)
		}
		for _, i := range w.Instances {
			prior[i.ID] = true
		}
		p.StartWaves = append(p.StartWaves, w)
	}
	if len(rec.HealthWaves) != 0 && checks == 0 {
		return p, errors.New("empty health evidence")
	}
	return p, nil
}
func validatePersistentPhase(raw []byte, rec localReceipt, finalization bool) error {
	p, err := persistentEventPlan(rec)
	if err != nil {
		return err
	}
	gated := len(rec.HealthWaves) != 0
	phase, count, err := auditEventsWithHealth(raw, p, gated)
	expectedPhase, expectedCount := "persistent-running-verified", len(expectedExerciseEventsWithHealth(p, gated))+1
	if finalization {
		expectedPhase, expectedCount = "all-running-observed", expectedCount-1
	}
	if err != nil || phase != expectedPhase || count != expectedCount {
		return errors.New("persistent start evidence incomplete or inconsistent")
	}
	return nil
}

// Inspect or stop only the exact receipt selected by the caller. No automatic
// replay after an interrupted stop, no action on unmatched or pending IDs.
func ManageLocal(ctx context.Context, dir, pin, binary string, stop bool) (LocalSessionReport, error) {
	if stop {
		return manageLocal(ctx, dir, pin, binary, localStop)
	}
	return manageLocal(ctx, dir, pin, binary, localStatus)
}

// StopLocalWithEvidence reports only completed durable shutdown boundaries.
// It cannot skip stop, deletion, inventory or original-process absence checks.
func StopLocalWithEvidence(ctx context.Context, dir, pin, binary string, observe func(LaunchEvidence) error) (LocalSessionReport, error) {
	if observe == nil {
		return LocalSessionReport{}, errors.New("independent stop observer required")
	}
	return manageLocalWithPolicy(ctx, dir, pin, binary, localStop, nil, nil, nil, nil, observe)
}

func ResumeLocalStop(ctx context.Context, dir, pin, binary string) (LocalSessionReport, error) {
	return manageLocal(ctx, dir, pin, binary, localResumeStop)
}

// ReviewLocalStop reuses the exact resume preconditions but never mutates a workload or releases a lease.
func ReviewLocalStop(ctx context.Context, dir, pin, binary string) (LocalSessionReport, error) {
	return manageLocal(ctx, dir, pin, binary, localReviewStop)
}

// FinalizeLocalStart covers only a complete, independently pinned receipt
// with the exact durable all-running prefix and all original live bindings.
// It never launches or restarts a guest or clears a pending marker.
func FinalizeLocalStart(ctx context.Context, dir, pin, binary string, apply bool) (LocalSessionReport, error) {
	if apply {
		return manageLocal(ctx, dir, pin, binary, localFinalizeStart)
	}
	return manageLocal(ctx, dir, pin, binary, localReviewStart)
}

// RecoverTerminalCleanup handles the narrow crash window after terminal
// evidence was written but before either cooperating reservation was released.
func RecoverTerminalCleanup(ctx context.Context, dir, pin, binary string, apply bool) (LocalSessionReport, error) {
	if apply {
		return manageLocal(ctx, dir, pin, binary, localReleaseCleanup)
	}
	return manageLocal(ctx, dir, pin, binary, localReviewCleanup)
}

type localSessionAction uint8

const (
	localStatus localSessionAction = iota
	localStop
	localReviewStop
	localResumeStop
	localReviewStart
	localFinalizeStart
	localReviewCleanup
	localReleaseCleanup
	localNetworkReview
	localConfinementReview
	localListenerReview
	localRestartStop
	localSupervisorStatus
	localSupervisorRecoveryReview
	localEndpointReview
	localAddressReview
)

// ReviewLocalNetwork reuses all receipt, lease, mapping, journal and
// inventory checks, then observes each live bound process without mutation.
func ReviewLocalNetwork(ctx context.Context, dir, pin, binary string) (LocalSessionReport, error) {
	return manageLocal(ctx, dir, pin, binary, localNetworkReview)
}

func ReviewLocalNetworkPolicy(ctx context.Context, s Spec, policy, policyPin, dir, pin, binary string) (LocalSessionReport, error) {
	p, e := CompileNetworkPlan(s, policy, policyPin)
	if e != nil {
		return LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}, e
	}
	return manageLocalWithPolicy(ctx, dir, pin, binary, localNetworkReview, &p, nil, nil, nil)
}
func matchReceiptNetworkPlan(rec localReceipt, p InstanceNetworkPlan) error {
	if rec.PlanSHA256 != p.InstancePlanSHA256 || len(rec.Bindings) != len(p.Instances) || !imagePattern.MatchString(p.NetworkPlanSHA256) {
		return errors.New("network plan does not match receipt instance plan")
	}
	seen := map[string]bool{}
	for _, id := range p.Instances {
		if _, ok := rec.Bindings[id]; !ok || seen[id] {
			return errors.New("network plan instance set differs from receipt")
		}
		seen[id] = true
	}
	for _, c := range p.Connections {
		if !seen[c.FromInstance] || !seen[c.ToInstance] {
			return errors.New("network plan connection not in receipt")
		}
	}
	return nil
}
func manageLocal(ctx context.Context, dir, pin, binary string, action localSessionAction) (LocalSessionReport, error) {
	return manageLocalWithPolicy(ctx, dir, pin, binary, action, nil, nil, nil, nil)
}
func ReviewLocalConfinement(ctx context.Context, s Spec, dir, pin, binary string) (LocalSessionReport, error) {
	p, e := PlanInstances(s)
	if e != nil {
		return LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}, e
	}
	return manageLocalWithPolicy(ctx, dir, pin, binary, localConfinementReview, nil, &p, nil, nil)
}

type listenerReview struct {
	id     string
	port   int
	health *engine.HealthRequest
	plan   string
}

func ReviewLocalListener(ctx context.Context, dir, pin, binary, id string, port int) (LocalSessionReport, error) {
	if engine.ValidateID(id) != nil || port < 1024 || port > 65535 {
		return LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}, errors.New("exact instance and unprivileged TCP port required")
	}
	return manageLocalWithPolicy(ctx, dir, pin, binary, localListenerReview, nil, nil, &listenerReview{id: id, port: port}, nil)
}
func ReviewLocalHealth(ctx context.Context, s Spec, dir, pin, binary, id, helper string) (LocalSessionReport, error) {
	r := LocalSessionReport{RecoveryReviewRequired: true}
	if engine.ValidateID(id) != nil {
		return r, errors.New("exact health instance required")
	}
	plan, e := PlanInstances(s)
	if e != nil {
		return r, e
	}
	for _, w := range plan.StartWaves {
		for _, i := range w.Instances {
			if i.ID == id && i.HTTPHealth != nil {
				h := i.HTTPHealth
				p := engine.HealthRequest{Port: h.Port, Path: h.Path, BodySHA256: h.BodySHA256, TimeoutMS: h.TimeoutMS, HelperSHA256: helper}
				return manageLocalWithPolicy(ctx, dir, pin, binary, localListenerReview, nil, nil, &listenerReview{id: id, port: p.Port, health: &p, plan: plan.PlanSHA256}, nil)
			}
		}
	}
	return r, errors.New("exact instance has no admitted HTTP health profile")
}
func manageLocalWithPolicy(ctx context.Context, dir, pin, binary string, action localSessionAction, policy *InstanceNetworkPlan, confinement *InstancePlan, listener *listenerReview, restart *restartReview, observations ...func(LaunchEvidence) error) (LocalSessionReport, error) {
	if len(observations) > 1 || (len(observations) == 1 && (action != localStop || observations[0] == nil)) {
		return LocalSessionReport{}, errors.New("invalid stop observer")
	}
	observe := func(phase string, wave int) error {
		if len(observations) == 1 {
			return observations[0](LaunchEvidence{Phase: phase, Session: dir, Pin: pin, Wave: wave})
		}
		return nil
	}
	stop := action == localStop || action == localResumeStop || action == localRestartStop
	terminal := action == localReviewCleanup || action == localReleaseCleanup
	applyTerminal := action == localReleaseCleanup
	resume := action == localReviewStop || action == localResumeStop || terminal
	finalization := action == localReviewStart || action == localFinalizeStart
	applyFinalize := action == localFinalizeStart
	r := LocalSessionReport{ReadOnly: !stop && !applyFinalize && !applyTerminal, RecoveryReviewRequired: true}
	if ctx == nil || os.Geteuid() == 0 || filepath.Base(binary) != "runc" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return r, errors.New("private local session required")
	}
	session := filepath.Base(dir)
	if !localSessionName.MatchString(session) {
		return r, errors.New("invalid local session name")
	}
	lease, e := acquireLocalLease(ctx, filepath.Dir(dir))
	if e != nil {
		return r, e
	}
	defer lease.close()
	if e = lease.checkActive(session); e != nil {
		return r, e
	}
	i, e := privateExerciseDir(dir)
	if e != nil {
		return r, e
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return r, e
	}
	defer root.Close()
	check := func() error {
		if e := lease.checkActive(session); e != nil {
			return e
		}
		a, e := privateExerciseDir(dir)
		if e != nil || !os.SameFile(i, a) {
			return errors.New("local session replaced")
		}
		b, e := root.Stat(".")
		if e != nil || !os.SameFile(i, b) {
			return errors.New("local session anchor mismatch")
		}
		return nil
	}
	if e = check(); e != nil {
		return r, e
	}
	raw, receiptIdentity, e := readPrivateRecord(root, "local-receipt.json", 64<<10)
	if e != nil {
		return r, e
	}
	rec, e := parseLocalReceipt(raw, pin, session, dir)
	if e != nil {
		return r, e
	}
	if action == localRestartStop || action == localSupervisorStatus || action == localSupervisorRecoveryReview || (action == localStop && restart != nil) {
		if e = matchSupervisorAdmission(rec, restart); e != nil {
			return r, e
		}
	}
	if policy != nil {
		if action != localNetworkReview && action != localEndpointReview && action != localAddressReview {
			return r, errors.New("network policy requires read-only review")
		}
		if e = matchReceiptNetworkPlan(rec, *policy); e != nil {
			return r, e
		}
	}
	mapping, e := acquireMappingStore(ctx, rec.Mapping.Store, filepath.Dir(dir))
	if e != nil {
		return r, e
	}
	defer mapping.close()
	if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
		return r, e
	}
	r.ReceiptSHA256 = pin
	r.Expected = len(rec.Bindings)
	r.RecoveryReviewRequired = true
	var intentIdentity os.FileInfo
	if resume {
		raw, info, err := readPrivateRecord(root, "stop-intent", 128)
		intentIdentity = info
		if err != nil || string(raw) != pin+"\n" {
			return r, errors.New("exact prior stop intent required")
		}
	} else if _, e = root.Lstat("stop-intent"); !os.IsNotExist(e) {
		return r, errors.New("previous stop intent exists; recovery review required")
	}
	var terminalIdentity os.FileInfo
	if terminal {
		record, info, err := readPrivateRecord(root, "cleanup-verified", 128)
		if err != nil || string(record) != pin+"\n" {
			return r, errors.New("exact terminal cleanup record required")
		}
		terminalIdentity = info
	} else if _, e = root.Lstat("cleanup-verified"); !os.IsNotExist(e) {
		return r, errors.New("cleanup record already exists; manual reservation review required")
	}
	log, logIdentity, e := readPrivateRecord(root, "events.ndjson", 64<<10)
	if e != nil {
		return r, e
	}
	if e = validatePersistentPhase(log, rec, finalization); e != nil {
		return r, e
	}
	checkLog := func() error {
		current, currentIdentity, err := readPrivateRecord(root, "events.ndjson", 64<<10)
		if err != nil || !samePrivateRecord(logIdentity, currentIdentity) || !bytes.Equal(log, current) {
			return errors.New("persistent start evidence changed during operation")
		}
		return nil
	}
	stateRoot := filepath.Join(dir, "runtime", "goreecloud-containers")
	stateIdentity, e := privateExerciseDir(stateRoot)
	if e != nil {
		return r, e
	}
	checkFinalization := func() error {
		if !finalization {
			return nil
		}
		return checkStartFinalizationEvidence(root, dir, rec, i, stateIdentity, mapping.identity)
	}
	if e = checkFinalization(); e != nil {
		return r, e
	}
	rt, e := engine.New(binary, stateRoot, nil)
	if e != nil {
		return r, e
	}
	before, e := rt.Inventory(ctx)
	if e != nil {
		return r, e
	}
	r.Pending = before.RecoveryRequired
	if terminal && (before.RecoveryRequired || len(before.Entries) != 0) {
		return r, errors.New("terminal cleanup requires empty runtime inventory")
	}
	if before.RecoveryRequired || len(before.Entries) > len(rec.Bindings) || (!resume && len(before.Entries) != len(rec.Bindings)) {
		return r, errors.New("local inventory uncertain or incomplete")
	}
	expected := map[string]engine.InstanceBinding{}
	for _, b := range rec.Bindings {
		expected[b.ID] = b
	}
	present := map[string]bool{}
	var stoppedIDs []string
	for _, x := range before.Entries {
		present[x.ID] = true
		b, ok := expected[x.ID]
		if !ok || !x.MetadataPresent || x.PendingOperation != "" {
			return r, errors.New("unexpected runtime instance")
		}
		status, e := rt.CheckBinding(ctx, b)
		if e != nil || status != x.Status {
			return r, errors.New("runtime binding or state changed")
		}
		if status == "running" {
			r.Running++
		} else if status == "stopped" && !finalization {
			r.Stopped++
			stoppedIDs = append(stoppedIDs, b.ID)
		} else {
			return r, errors.New("unexpected local state")
		}
	}
	if resume {
		// Missing entries must be from an already reached reverse wave; do not
		// permit a skipped dependency wave or assume a failed state query is absent.
		earlierPresent := false
		for _, wave := range rec.StopWaves {
			wavePresent := false
			for _, id := range wave {
				b := rec.Bindings[id]
				if present[b.ID] {
					wavePresent = true
					continue
				}
				if earlierPresent {
					return r, errors.New("missing instance outside completed reverse waves")
				}
				if e = rt.CheckAbsentBinding(ctx, b); e != nil {
					return r, e
				}
				r.MissingProcessAbsent++
			}
			earlierPresent = earlierPresent || wavePresent
		}
	}
	after, e := rt.Inventory(ctx)
	if e != nil || !reflect.DeepEqual(before, after) {
		return r, errors.New("local inventory changed")
	}
	if e = check(); e != nil {
		return r, e
	}
	if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
		return r, e
	}
	// Re-read the exact receipt and prior stop intent after inventory observations.
	checkReceipt := func() error {
		confirmed, info, err := readPrivateRecord(root, "local-receipt.json", 64<<10)
		if err != nil || !samePrivateRecord(receiptIdentity, info) || !bytes.Equal(raw, confirmed) {
			return errors.New("local receipt changed during review")
		}
		return nil
	}
	checkIntent := func() error {
		intent, info, err := readPrivateRecord(root, "stop-intent", 128)
		if err != nil || !samePrivateRecord(intentIdentity, info) || string(intent) != pin+"\n" {
			return errors.New("stop intent changed")
		}
		return nil
	}
	if e = checkReceipt(); e != nil {
		return r, e
	}
	if resume {
		if e = checkIntent(); e != nil {
			return r, e
		}
	}
	if e = checkLog(); e != nil {
		return r, e
	}
	if action == localNetworkReview || action == localConfinementReview || action == localListenerReview || action == localEndpointReview || action == localAddressReview {
		if r.Running != r.Expected || r.Stopped != 0 {
			return r, errors.New("review requires all original live bindings")
		}
		total, loopback, confined := 0, 0, 0
		var listenerObserved, healthComplete, healthVerified bool
		var endpointCount, endpointReady int
		var addressOverlap bool
		namespaces := map[engine.NamespaceIdentity]bool{}
		namespaceByID := map[string]engine.NamespaceIdentity{}
		if action == localListenerReview {
			if listener == nil {
				return r, errors.New("listener review target required")
			}
			b, ok := rec.Bindings[listener.id]
			if !ok {
				return r, errors.New("listener target not in receipt")
			}
			var err error
			if listener.health != nil {
				r.ReadOnly = false
				if listener.plan != rec.PlanSHA256 {
					return r, errors.New("health plan does not match receipt")
				}
				obs, e := rt.ProbeBoundHTTP(ctx, b, *listener.health)
				if e != nil {
					return r, e
				}
				listenerObserved, healthComplete, healthVerified = true, true, obs.ResponseVerified
			} else {
				listenerObserved, err = rt.ObserveBoundListener(ctx, b, listener.port)
				if err != nil {
					return r, err
				}
			}
		} else if action == localConfinementReview {
			if confinement == nil || confinement.PlanSHA256 != rec.PlanSHA256 || confinement.InstanceCount != len(rec.Bindings) {
				return r, errors.New("confinement plan does not match receipt")
			}
			raw, _, err := readPrivateRecord(mapping.root, rec.Mapping.Name, 4096)
			if err != nil || digestBytes(raw) != rec.Mapping.SHA256 {
				return r, errors.New("mapping reservation pin mismatch")
			}
			reserved, err := parseMappingRecord(raw)
			if err != nil || reserved.Session != dir || len(reserved.UIDs) != len(rec.Bindings) || len(reserved.GIDs) != len(rec.Bindings) {
				return r, errors.New("mapping reservation does not match session")
			}
			uids, gids := map[uint32]bool{}, map[uint32]bool{}
			for _, id := range reserved.UIDs {
				uids[id] = true
			}
			for _, id := range reserved.GIDs {
				gids[id] = true
			}
			seen := map[string]bool{}
			for _, wave := range confinement.StartWaves {
				for _, i := range wave.Instances {
					b, ok := rec.Bindings[i.ID]
					if !ok || seen[i.ID] {
						return r, errors.New("confinement instance set differs from receipt")
					}
					seen[i.ID] = true
					ev, err := rt.ObserveBoundConfinement(ctx, b, i.CPUMilli, i.MemoryBytes)
					if err != nil {
						return r, err
					}
					if !uids[ev.UID] || !gids[ev.GID] {
						return r, errors.New("observed subordinate identity outside or repeated in reservation")
					}
					delete(uids, ev.UID)
					delete(gids, ev.GID)
					confined++
				}
			}
			if confined != r.Expected || len(uids) != 0 || len(gids) != 0 {
				return r, errors.New("incomplete confinement census")
			}
		} else {
			for _, b := range rec.Bindings {
				n, err := rt.ObserveBoundNetwork(ctx, b)
				if err != nil {
					return r, err
				}
				if namespaces[n.Namespace] {
					return r, errors.New("shared network namespace observed")
				}
				namespaces[n.Namespace] = true
				namespaceByID[b.ID] = n.Namespace
				total += n.InterfaceCount
				if n.LoopbackOnly {
					loopback++
				}
			}
		}
		if action == localEndpointReview {
			if policy == nil || loopback != r.Expected || len(namespaces) != r.Expected {
				return r, errors.New("isolated policy-bound endpoints required")
			}
			endpointCount, endpointReady, e = reviewPolicyEndpoints(ctx, *policy, func(c context.Context, id string, port int) (bool, error) {
				b, ok := rec.Bindings[id]
				if !ok {
					return false, errors.New("endpoint binding unavailable")
				}
				return rt.ObserveBoundListener(c, b, port)
			})
			if e != nil {
				return r, e
			}
		}
		if action == localAddressReview {
			if policy == nil || policy.addressReview == nil || loopback != r.Expected || len(namespaces) != r.Expected {
				return r, errors.New("isolated receipt-bound address proposal required")
			}
			a := policy.addressReview
			prefix, err := netip.ParsePrefix(a.CIDR)
			if err != nil || a.NetworkPlanSHA256 != policy.NetworkPlanSHA256 || len(a.Addresses) != r.Expected || !imagePattern.MatchString(a.AddressPlanSHA256) {
				return r, errors.New("address proposal differs from receipt")
			}
			addressOverlap, e = checkLocalAddressOverlap(ctx, prefix, observeLocalIPv4)
			if e != nil {
				return r, e
			}
			// Recheck all namespace identities after the host observation.
			finalNS := map[engine.NamespaceIdentity]bool{}
			for _, b := range rec.Bindings {
				n, err := rt.ObserveBoundNetwork(ctx, b)
				if err != nil || !n.LoopbackOnly || namespaceByID[b.ID] != n.Namespace || finalNS[n.Namespace] {
					return r, errors.New("guest network changed during address review")
				}
				finalNS[n.Namespace] = true
			}
		}
		observed, err := rt.Inventory(ctx)
		if err != nil || !reflect.DeepEqual(before, observed) {
			return r, errors.New("inventory changed during live review")
		}
		for _, b := range rec.Bindings {
			status, err := rt.CheckBinding(ctx, b)
			if err != nil || status != "running" {
				return r, errors.New("live review binding changed")
			}
		}
		if e = check(); e != nil {
			return r, e
		}
		if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
			return r, e
		}
		if e = checkReceipt(); e != nil {
			return r, e
		}
		if e = checkLog(); e != nil {
			return r, e
		}
		if e = ctx.Err(); e != nil {
			return r, e
		}
		if action == localListenerReview {
			if listener.health != nil {
				r.HealthObservationComplete = healthComplete
				r.HealthVerified = healthVerified
				r.BindingsObserved = true
				r.RecoveryReviewRequired = !healthVerified
				if !healthVerified {
					return r, errors.New("application response did not match expectation")
				}
				return r, nil
			}
			r.ListenerObservationComplete = true
			r.LoopbackListenerObserved = listenerObserved
			r.BindingsObserved = true
			r.RecoveryReviewRequired = !listenerObserved
			if !listenerObserved {
				return r, errors.New("requested loopback listener not observed")
			}
			return r, nil
		}
		if action == localConfinementReview {
			r.ConfinementInstancesObserved = confined
			r.ConfinementObservationComplete = true
			r.BindingsObserved = true
			r.RecoveryReviewRequired = false
			return r, nil
		}
		r.DistinctNetworkNamespacesObserved = len(namespaces)
		r.NetworkInterfacesObserved = total
		r.LoopbackOnlyInstances = loopback
		r.NetworkObservationComplete = true
		r.BindingsObserved = true
		r.RecoveryReviewRequired = loopback != r.Expected
		if policy != nil {
			if r.RecoveryReviewRequired {
				return r, errors.New("unexpected existing interfaces; preserve review evidence")
			}
			r.NetworkPolicyMatched = true
			r.NetworkPlanSHA256 = policy.NetworkPlanSHA256
			r.ProposedConnections = len(policy.Connections)
		}
		if action == localAddressReview {
			r.AddressPlanSHA256 = policy.addressReview.AddressPlanSHA256
			r.LocalIPv4OverlapObservationComplete = true
			r.LocalIPv4OverlapFound = addressOverlap
			r.RecoveryReviewRequired = addressOverlap
			if addressOverlap {
				return r, errors.New("proposed subnet overlaps observed local IPv4 interfaces or main routes")
			}
		}
		if action == localEndpointReview {
			r.EndpointObservationComplete = true
			r.ProposedEndpoints = endpointCount
			r.ObservedListeningEndpoints = endpointReady
			r.MissingListeningEndpoints = endpointCount - endpointReady
			r.EndpointAvailabilityVerified = endpointCount > 0 && endpointReady == endpointCount
			r.RecoveryReviewRequired = !r.EndpointAvailabilityVerified
			if r.RecoveryReviewRequired {
				return r, errors.New("one or more proposed endpoints unavailable; no connectivity verified")
			}
		}
		return r, nil
	}
	r.BindingsObserved = true
	r.stoppedSetKey = failureSetKey(pin, stoppedIDs)
	if terminal {
		verifyTerminal := func() error {
			if err := check(); err != nil {
				return err
			}
			if err := checkMapping(mapping, rec.Mapping, dir); err != nil {
				return err
			}
			if err := checkReceipt(); err != nil {
				return err
			}
			if err := checkIntent(); err != nil {
				return err
			}
			if err := checkLog(); err != nil {
				return err
			}
			b, info, err := readPrivateRecord(root, "cleanup-verified", 128)
			if err != nil || !samePrivateRecord(terminalIdentity, info) || string(b) != pin+"\n" {
				return errors.New("terminal record changed")
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			return nil
		}
		if r.MissingProcessAbsent != r.Expected {
			return r, errors.New("all original processes must be absent")
		}
		if e = verifyTerminal(); e != nil {
			return r, e
		}
		r.TerminalCleanupChecksPassed = true
		if !applyTerminal {
			return r, nil
		}
		// No stop, delete, journal clearing, or runtime recreation.
		for _, b := range rec.Bindings {
			if e = rt.CheckAbsentBinding(ctx, b); e != nil {
				return r, e
			}
		}
		again, err := rt.Inventory(ctx)
		if err != nil || again.RecoveryRequired || len(again.Entries) != 0 {
			return r, errors.New("terminal runtime inventory changed")
		}
		if e = verifyTerminal(); e != nil {
			return r, e
		}
		if e = syncDirectory(root); e != nil {
			return r, e
		}
		if e = releaseMappings(mapping, rec.Mapping, dir); e != nil {
			return r, e
		}
		if e = lease.release(session); e != nil {
			return r, e
		}
		r.CleanupVerified = true
		r.RecoveryReviewRequired = false
		return r, nil
	}
	if finalization {
		if r.Running != r.Expected {
			return r, errors.New("all original live bindings required")
		}
		if e = checkFinalization(); e != nil {
			return r, e
		}
		r.StartFinalizationChecksPassed = true
		if !applyFinalize {
			return r, nil
		}
		if e = ctx.Err(); e != nil {
			return r, e
		}
		if e = appendPersistentFinalEvent(root, log, logIdentity, rec); e != nil {
			return r, e
		}
		if e = check(); e != nil {
			return r, e
		}
		if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
			return r, e
		}
		if e = checkFinalization(); e != nil {
			return r, e
		}
		if e = checkReceipt(); e != nil {
			return r, e
		}
		observed, e := rt.Inventory(ctx)
		if e != nil || !reflect.DeepEqual(before, observed) {
			return r, errors.New("inventory changed after finalization; preserve session")
		}
		for _, b := range rec.Bindings {
			status, err := rt.CheckBinding(ctx, b)
			if err != nil || status != "running" {
				return r, errors.New("binding changed after finalization; preserve session")
			}
		}
		r.StartFinalized = true
		r.RecoveryReviewRequired = false
		return r, nil
	}
	r.StopResumeChecksPassed = resume
	r.RecoveryReviewRequired = resume
	if !stop {
		if action == localSupervisorStatus || action == localSupervisorRecoveryReview {
			r.RecoveryReviewRequired = true
			if e = ctx.Err(); e != nil {
				return r, e
			}
			if r.Running == r.Expected && r.Stopped == 0 {
				boot, err := readSupervisorClock()
				if err != nil {
					return r, err
				}
				for _, b := range rec.Bindings {
					if b.BootSHA256 != boot.boot {
						return r, errors.New("supervisor checkpoint boot mismatch")
					}
				}
				cp := supervisorCheckpoint{Version: 1, Session: dir, ReceiptSHA256: pin, PlanSHA256: rec.PlanSHA256, AdmissionSHA256: rec.AdmissionSHA256, MappingStore: rec.Mapping.Store, BootSHA256: boot.boot}
				expected := ""
				if action == localSupervisorRecoveryReview {
					expected = restart.checkpointPin
				}
				r.SupervisorCheckpointSHA256, e = ensureSupervisorCheckpoint(root, cp, expected, action == localSupervisorStatus)
				if e != nil {
					r.RecoveryReviewRequired = true
					return r, e
				}
				if e = check(); e != nil {
					return r, e
				}
				if e = checkReceipt(); e != nil {
					return r, e
				}
				if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
					return r, e
				}
				if e = checkLog(); e != nil {
					return r, e
				}
				final, e := rt.Inventory(ctx)
				if e != nil || !reflect.DeepEqual(after, final) {
					return r, errors.New("inventory changed during supervisor checkpoint")
				}
				for _, b := range rec.Bindings {
					status, err := rt.CheckBinding(ctx, b)
					if err != nil || status != "running" {
						return r, errors.New("binding changed during supervisor checkpoint")
					}
				}
			} else if action == localSupervisorRecoveryReview {
				return r, errors.New("checkpoint review requires all original running bindings")
			}
			r.RecoveryReviewRequired = false
		}
		return r, nil
	}
	var verifySupervisorAttempt func() error
	if action == localRestartStop {
		if r.Stopped < 1 || r.Running+r.Stopped != r.Expected || !r.BindingsObserved {
			return r, errors.New("restart requires verified stopped original guest")
		}
		if restart.expectedStoppedSet != "" && restart.expectedStoppedSet != r.stoppedSetKey {
			return r, errors.New("supervised stopped set changed; no restart")
		}
		if restart.expectedStoppedSet != "" {
			if restart.checkSupervisor == nil {
				return r, errors.New("exclusive supervisor lease required")
			}
			if e = restart.checkSupervisor(); e != nil {
				return r, e
			}
			// The session and mapping leases are already held. Consume
			// this generation's automatic attempt before preparation.
			// An incomplete marker also prevents replay.
			if _, e = root.Lstat(supervisorAttemptName); !os.IsNotExist(e) {
				return r, errors.New("supervisor attempt already recorded or uncertain; manual recovery review required")
			}
			var clock func() (supervisorClock, error)
			if restart.policy != nil {
				clock = func() (supervisorClock, error) {
					c, err := readSupervisorClock()
					if err != nil {
						return c, err
					}
					for _, b := range rec.Bindings {
						if b.BootSHA256 != c.boot {
							return c, errors.New("supervisor boot identity differs from receipt")
						}
					}
					return c, nil
				}
			}
			budgetCheck, used, err := consumeSupervisorBudgetPolicy(ctx, lease.root, pin, restart.expectedStoppedSet, restart.policy, clock)
			restart.budgetUsed = used
			if err != nil {
				return r, err
			}
			attemptCheck, err := recordSupervisorAttempt(ctx, root, pin, restart.expectedStoppedSet)
			if err != nil {
				return r, err
			}
			verifySupervisorAttempt = func() error {
				if err := restart.checkSupervisor(); err != nil {
					return err
				}
				if err := lease.check(); err != nil {
					return err
				}
				if err := budgetCheck(); err != nil {
					return err
				}
				return attemptCheck()
			}
		}
		if e = restart.checkInputs(ctx); e != nil {
			return r, e
		}
		if e = check(); e != nil {
			return r, e
		}
		if e = checkReceipt(); e != nil {
			return r, e
		}
		if e = checkLog(); e != nil {
			return r, e
		}
		if e = checkMapping(mapping, rec.Mapping, dir); e != nil {
			return r, e
		}
		reviewed, err := rt.Inventory(ctx)
		if err != nil || !reflect.DeepEqual(before, reviewed) {
			return r, errors.New("inventory changed during restart preparation")
		}
		for _, b := range rec.Bindings {
			state, err := rt.CheckBinding(ctx, b)
			if err != nil {
				return r, err
			}
			found := false
			for _, x := range before.Entries {
				if x.ID == b.ID && x.Status == state {
					found = true
				}
			}
			if !found {
				return r, errors.New("binding changed during restart preparation")
			}
		}
		if e = ctx.Err(); e != nil {
			return r, e
		}

	}
	if verifySupervisorAttempt != nil {
		if e = verifySupervisorAttempt(); e != nil {
			return r, e
		}
	}
	// Durable intent before first signal, never automatically resume on failure.
	r.RecoveryReviewRequired = true
	var f *os.File
	if !resume {
		f, e = root.OpenFile("stop-intent", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return r, e
		}
		_, e = f.WriteString(pin + "\n")
		if e == nil {
			e = f.Sync()
		}
		if e = errors.Join(e, f.Close()); e != nil {
			return r, e
		}
		if e = syncDirectory(root); e != nil {
			return r, e
		}
		intent, info, err := readPrivateRecord(root, "stop-intent", 128)
		if err != nil || string(intent) != pin+"\n" {
			return r, errors.New("new stop intent not verified")
		}
		intentIdentity = info
	}

	checkStopEvidence := func() error {
		if e := check(); e != nil {
			return e
		}
		if e := checkMapping(mapping, rec.Mapping, dir); e != nil {
			return e
		}
		if e := checkReceipt(); e != nil {
			return e
		}
		if e := checkIntent(); e != nil {
			return e
		}
		if verifySupervisorAttempt != nil {
			if e := verifySupervisorAttempt(); e != nil {
				return e
			}
		}
		return checkLog()
	}
	if e = observe("stop-intent", 0); e != nil {
		return r, e
	}
	for waveIndex, wave := range rec.StopWaves {
		if e = checkStopEvidence(); e != nil {
			return r, e
		}
		remaining := []string{}
		for _, id := range wave {
			if present[rec.Bindings[id].ID] {
				remaining = append(remaining, id)
			}
		}
		if len(remaining) == 0 {
			continue
		}
		if e = parallelInstances(ctx, remaining, func(c context.Context, id string) error { return rt.StopBound(c, rec.Bindings[id]) }); e != nil {
			return r, errors.New("bound stop wave incomplete; preserve session")
		}
		if e = checkStopEvidence(); e != nil {
			return r, e
		}
		if e = parallelInstances(ctx, remaining, func(c context.Context, id string) error { return rt.DeleteBound(c, rec.Bindings[id]) }); e != nil {
			return r, errors.New("bound deletion wave incomplete; preserve session")
		}
		if len(observations) == 1 {
			if e = checkStopEvidence(); e != nil {
				return r, e
			}
			for _, id := range remaining {
				if e = rt.CheckAbsentBinding(ctx, rec.Bindings[id]); e != nil {
					return r, e
				}
			}
			if e = observe("completed-stop-wave", waveIndex+1); e != nil {
				return r, e
			}
		}
	}
	inv, e := rt.Inventory(ctx)
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != 0 {
		return r, errors.New("local cleanup inventory uncertain")
	}
	for _, b := range rec.Bindings {
		if e = rt.CheckAbsentBinding(ctx, b); e != nil {
			return r, e
		}
	}
	if e = check(); e != nil {
		return r, e
	}
	if e = checkStopEvidence(); e != nil {
		return r, e
	}
	f, e = root.OpenFile("cleanup-verified", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return r, e
	}
	_, e = f.WriteString(pin + "\n")
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return r, e
	}
	if e = syncDirectory(root); e != nil {
		return r, e
	}
	if e = observe("terminal-cleanup", 0); e != nil {
		return r, e
	}
	if len(observations) == 1 {
		if e = checkStopEvidence(); e != nil {
			return r, e
		}
		terminal, _, err := readPrivateRecord(root, "cleanup-verified", 128)
		if err != nil || string(terminal) != pin+"\n" {
			return r, errors.New("terminal evidence changed")
		}
		for _, b := range rec.Bindings {
			if e = rt.CheckAbsentBinding(ctx, b); e != nil {
				return r, e
			}
		}
		again, err := rt.Inventory(ctx)
		if err != nil || again.RecoveryRequired || len(again.Entries) != 0 {
			return r, errors.New("terminal inventory changed")
		}
	}
	if e = releaseMappings(mapping, rec.Mapping, dir); e != nil {
		return r, e
	}
	if e = lease.release(session); e != nil {
		return r, e
	}
	r.Running = 0
	r.Stopped = 0
	r.CleanupVerified = true
	r.RecoveryReviewRequired = false
	return r, nil
}

func matchSupervisorAdmission(rec localReceipt, want *restartReview) error {
	if want == nil || !imagePattern.MatchString(want.plan) || !imagePattern.MatchString(want.admission) || want.mapping == "" || rec.PlanSHA256 != want.plan || rec.AdmissionSHA256 != want.admission || rec.Mapping.Store != want.mapping {
		return errors.New("supervision requires original plan, admission and mapping store")
	}
	return nil
}
