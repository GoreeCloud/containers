package stack

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/GoreeCloud/containers/internal/engine"
)

// Only a complete observed-wave boundary is reviewed. A create/start intent
// without its observation, missing independent pin, or unknown process is
// never converted into a recoverable binding.
type PartialLaunchReport struct {
	ReadOnly               bool `json:"readOnly"`
	CompletedWaves         int  `json:"completedWaves"`
	BoundRunning           int  `json:"boundRunning"`
	BoundStopped           int  `json:"boundStopped"`
	EvidenceVerified       bool `json:"evidenceVerified"`
	RecoveryReviewRequired bool `json:"recoveryReviewRequired"`
	RecoveryAuthorized     bool `json:"recoveryAuthorized"`
	DeploymentAuthorized   bool `json:"deploymentAuthorized"`
}

type partialRecord struct {
	name     string
	raw      []byte
	identity os.FileInfo
	limit    int64
}

func loadPartialRecord(root *os.Root, name string, limit int64) (partialRecord, error) {
	b, i, e := readPrivateRecord(root, name, limit)
	return partialRecord{name, b, i, limit}, e
}
func (r partialRecord) recheck(root *os.Root) error {
	b, i, e := readPrivateRecord(root, r.name, r.limit)
	if e != nil || !samePrivateRecord(r.identity, i) || !bytes.Equal(r.raw, b) {
		return errors.New("partial launch evidence changed")
	}
	return nil
}
func parsePartialWave(raw []byte, pin, pre, initial, previous string, w InstanceWave, receipt initialSessionReceipt) (map[string]engine.InstanceBinding, error) {
	var rec launchCheckpoint
	if !imagePattern.MatchString(pin) || digestBytes(raw) != pin || strictAuditJSON(raw, &rec) != nil || rec.Version != 1 || rec.Wave != w.Number || rec.PrelaunchSHA256 != pre || rec.InitialReceiptSHA256 != initial || rec.PreviousSHA256 != previous || len(rec.Bindings) != len(w.Instances) {
		return nil, errors.New("partial launch checkpoint pin or sequence mismatch")
	}
	for _, i := range w.Instances {
		b, ok := rec.Bindings[i.ID]
		if !ok || b.ID != receipt.RuntimeIDs[i.ID] || b.Bundle != receipt.Bundles[i.ID] || b.ProcessPID <= 0 || b.MetadataInode == 0 || !imagePattern.MatchString(b.BootSHA256) || !imagePattern.MatchString(b.ProcessSHA256) {
			return nil, errors.New("partial launch checkpoint binding mismatch")
		}
	}
	return rec.Bindings, nil
}
func partialBoundary(raw []byte, p InstancePlan, gated bool, count int) error {
	phase, n, e := auditEventsWithHealth(raw, p, gated)
	if e != nil || count < 1 || count > len(p.StartWaves) || phase != "running-observed" {
		return errors.New("exact completed startup wave boundary required")
	}
	events := expectedExerciseEventsWithHealth(p, gated)
	completed := 0
	for _, ev := range events[:n] {
		if ev.Phase == "running-observed" {
			completed++
		}
	}
	if completed != count {
		return errors.New("checkpoint count does not match startup boundary")
	}
	return nil
}

type partialObserver interface {
	Inventory(context.Context) (engine.InventoryReport, error)
	CheckBinding(context.Context, engine.InstanceBinding) (string, error)
}

func observePartial(ctx context.Context, rt partialObserver, bindings map[string]engine.InstanceBinding) (int, int, error) {
	inv, e := rt.Inventory(ctx)
	if e != nil || inv.RecoveryRequired || len(inv.Entries) != len(bindings) {
		return 0, 0, errors.New("partial runtime inventory incomplete or uncertain")
	}
	expected := map[string]engine.InstanceBinding{}
	for _, b := range bindings {
		expected[b.ID] = b
	}
	running, stopped := 0, 0
	seen := map[string]bool{}
	for _, x := range inv.Entries {
		b, ok := expected[x.ID]
		if !ok || seen[x.ID] || !x.MetadataPresent || x.PendingOperation != "" {
			return 0, 0, errors.New("unexpected partial runtime instance")
		}
		seen[x.ID] = true
		status, e := rt.CheckBinding(ctx, b)
		if e != nil || status != x.Status {
			return 0, 0, errors.New("original partial binding changed")
		}
		switch status {
		case "running":
			running++
		case "stopped":
			stopped++
		default:
			return 0, 0, errors.New("unreviewed partial runtime state")
		}
	}
	after, e := rt.Inventory(ctx)
	if e != nil || !reflect.DeepEqual(inv, after) {
		return 0, 0, errors.New("partial runtime inventory changed")
	}
	return running, stopped, ctx.Err()
}

// ReviewPartialLaunch never creates a binding from current state. All pins
// must originate from the original invocation and be retained independently.
// Cooperating session/mapping and runtime observation locks may be acquired.
func ReviewPartialLaunch(ctx context.Context, s Spec, admission, admissionPin, dir, binary, prePin string, pins []string) (r PartialLaunchReport, err error) {
	r.ReadOnly = true
	r.RecoveryReviewRequired = true
	if ctx == nil || os.Geteuid() == 0 || filepath.Base(binary) != "runc" || !localSessionName.MatchString(filepath.Base(dir)) || !imagePattern.MatchString(prePin) || len(pins) < 1 || len(pins) > 4 {
		return r, errors.New("original partial launch pins required")
	}
	_, p, review, e := LoadExercise(s, admission, admissionPin)
	if e != nil {
		return r, e
	}
	if len(pins) > len(p.StartWaves) {
		return r, errors.New("too many checkpoint pins")
	}
	parent := filepath.Dir(dir)
	session := filepath.Base(dir)
	lease, e := acquireLocalLease(ctx, parent)
	if e != nil {
		return r, e
	}
	defer lease.close()
	if e = lease.checkActive(session); e != nil {
		return r, e
	}
	identity, e := privateExerciseDir(dir)
	if e != nil {
		return r, e
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return r, e
	}
	defer root.Close()
	records := []partialRecord{}
	load := func(name string, limit int64) ([]byte, error) {
		v, e := loadPartialRecord(root, name, limit)
		if e != nil {
			return nil, e
		}
		records = append(records, v)
		return v.raw, nil
	}
	raw, e := load("prelaunch.json", 4096)
	var pre prelaunchRecord
	if e != nil || digestBytes(raw) != prePin || strictAuditJSON(raw, &pre) != nil || pre.Version != 1 || pre.Session != dir || pre.SessionIdentity != prelaunchFileIdentity(identity) || pre.PlanSHA256 != p.PlanSHA256 || pre.AdmissionSHA256 != admissionPin {
		return r, errors.New("original prelaunch record mismatch")
	}
	raw, e = load("launch-intent", 128)
	if e != nil || string(raw) != prePin+"\n" {
		return r, errors.New("original launch intent mismatch")
	}
	raw, e = load("receipt.json", 64<<10)
	if e != nil {
		return r, e
	}
	initial := digestBytes(raw)
	receipt, e := validateInitialReceipt(raw, p, review, dir)
	if e != nil {
		return r, e
	}
	raw, e = load("events.ndjson", 64<<10)
	if e != nil {
		return r, e
	}
	if e = partialBoundary(raw, p, review.DependencyHealthRequired, len(pins)); e != nil {
		return r, e
	}
	raw, e = load("mapping-reservation.json", 4096)
	var ref mappingReference
	if e != nil || strictAuditJSON(raw, &ref) != nil || !validMappingReference(ref) || ref.Store != pre.MappingStore {
		return r, errors.New("original mapping reference unavailable")
	}
	mapping, e := acquireMappingStore(ctx, ref.Store, parent)
	if e != nil {
		return r, e
	}
	defer mapping.close()
	if prelaunchFileIdentity(mapping.identity) != pre.MappingIdentity {
		return r, errors.New("mapping store identity changed")
	}
	state := filepath.Join(dir, "runtime", "goreecloud-containers")
	stateIdentity, e := privateExerciseDir(state)
	if e != nil || prelaunchFileIdentity(stateIdentity) != pre.RuntimeIdentity {
		return r, errors.New("runtime directory identity changed")
	}
	bindings := map[string]engine.InstanceBinding{}
	previous := ""
	for n, pin := range pins {
		raw, e = load(launchCheckpointName(n+1), 64<<10)
		if e != nil {
			return r, e
		}
		b, e := parsePartialWave(raw, pin, prePin, initial, previous, p.StartWaves[n], receipt)
		if e != nil {
			return r, e
		}
		for id, v := range b {
			if _, ok := bindings[id]; ok {
				return r, errors.New("duplicate partial binding")
			}
			bindings[id] = v
		}
		previous = pin
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := lease.checkActive(session); e != nil {
			return e
		}
		if e := checkMapping(mapping, ref, dir); e != nil {
			return e
		}
		a, e := privateExerciseDir(dir)
		if e != nil || !os.SameFile(a, identity) {
			return errors.New("partial session replaced")
		}
		a, e = root.Stat(".")
		if e != nil || !os.SameFile(a, identity) {
			return errors.New("partial session anchor changed")
		}
		a, e = privateExerciseDir(state)
		if e != nil || !os.SameFile(a, stateIdentity) {
			return errors.New("partial runtime root changed")
		}
		for _, n := range []string{"local-receipt.json", "stop-intent", "cleanup-verified", "prelaunch-cancelled", "partial-rollback-intent", "partial-rollback-complete"} {
			if _, e := root.Lstat(n); !os.IsNotExist(e) {
				return errors.New("complete or prior recovery evidence exists")
			}
		}
		for n := len(pins) + 1; n <= 4; n++ {
			if _, e := root.Lstat(launchCheckpointName(n)); !os.IsNotExist(e) {
				return errors.New("unreviewed additional checkpoint")
			}
		}
		for _, v := range records {
			if e := v.recheck(root); e != nil {
				return e
			}
		}
		return nil
	}
	if e = check(); e != nil {
		return r, e
	}
	rt, e := engine.New(binary, state, nil)
	if e != nil {
		return r, e
	}
	running, stopped, e := observePartial(ctx, rt, bindings)
	if e != nil {
		return r, e
	}
	if e = check(); e != nil {
		return r, e
	}
	r.CompletedWaves = len(pins)
	r.BoundRunning = running
	r.BoundStopped = stopped
	r.EvidenceVerified = true
	return r, nil
}
