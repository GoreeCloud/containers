package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Test-only fault injection. The real guarded runner still checks the
// installed runtime. No product CLI, signal override, or host mutation.
type interruptedFixtureRunner struct {
	delegate            Runner
	root, id, operation string
	binary              string
	before              bool
	marker              []byte
}

func (r *interruptedFixtureRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if binary != r.binary || len(args) < 4 || args[0] != "--root" || args[1] != r.root {
		return nil, errors.New("unexpected fixture invocation")
	}
	if args[2] != r.operation {
		return r.delegate.Run(ctx, binary, args...)
	}
	if (r.operation == "create" && (len(args) != 6 || args[3] != "--bundle" || args[5] != r.id)) || (r.operation == "kill" && (len(args) != 5 || args[3] != r.id || args[4] != "SIGTERM")) {
		return nil, errors.New("unexpected fault injection command")
	}
	raw, e := os.ReadFile(filepath.Join(r.root, "journal", r.id+".pending"))
	if e != nil {
		return nil, e
	}
	var record journalRecord
	if json.Unmarshal(raw, &record) != nil || !validJournalRecord(record, r.id) || (r.before && record.Version != 3) || (!r.before && record.Version != 4) {
		return nil, errors.New("expected durable original marker")
	}
	r.marker = append([]byte(nil), raw...)
	if !r.before {
		if _, e = r.delegate.Run(ctx, binary, args...); e != nil {
			return nil, e
		}
	}
	return nil, errors.New("deliberate fixture interruption")
}
func TestLiveInterruptedRecoveryFixture(t *testing.T) {
	w := os.Getenv("GC_LIVE_RECOVERY_FIXTURE")
	if w == "" {
		t.Skip("explicit isolated VPS fixture required")
	}
	if !regexp.MustCompile("^/tmp/gc-vps-canary[.][A-Za-z0-9]{8}$").MatchString(w) || os.Geteuid() == 0 || os.Getenv("GC_REQUIRE_STAGING_SCOPE") != "1" || os.Getenv("XDG_RUNTIME_DIR") != filepath.Join(w, "runtime") {
		t.Fatal("invalid fixture context")
	}
	host, e := os.Hostname()
	runtime := "/usr/bin/runc"
	if e != nil {
		t.Fatal("fixture hostname unavailable")
	}
	switch os.Getenv("GC_LIVE_RECOVERY_TARGET") {
	case "":
		if host != "goreecloud-vps-mesh" {
			t.Fatal("authorized VPS fixture host required")
		}
	case "github-disposable":
		if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("CI") != "true" || host == "goreecloud-vps-mesh" {
			t.Fatal("disposable GitHub-hosted fixture required")
		}
		runtime = "/usr/local/bin/runc"
	default:
		t.Fatal("unsupported fixture target")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if e = VerifyManagedStaging(ctx); e != nil {
		t.Fatal(e)
	}
	// Workspaces are unique. Never reuse an earlier test runtime.
	base := filepath.Join(w, "runtime")
	root, e := PrepareStateRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	rt, e := New(runtime, root, nil)
	if e != nil {
		t.Fatal(e)
	}
	original, ok := rt.Runner.(guardedRuntimeRunner)
	if !ok {
		t.Fatal("guarded runner required")
	}
	dir := filepath.Join(w, "bundle")
	suffix := strings.ToLower(strings.TrimPrefix(filepath.Base(w), "gc-vps-canary."))
	createID, stopID := "gc-recovery-"+suffix+"-create", "gc-recovery-"+suffix+"-stop"
	fault := &interruptedFixtureRunner{delegate: original.delegate, binary: runtime, root: root, id: createID, operation: "create", before: true}
	guard := original
	guard.delegate = fault
	rt.Runner = guard
	if e = rt.Create(ctx, createID, dir); !errors.Is(e, ErrUnresolvedMutation) || len(fault.marker) == 0 {
		t.Fatal("pre-create interruption not observed", e)
	}
	pin := volumeDigest(fault.marker)
	report, e := rt.ReviewCreateIntent(ctx, createID, pin)
	if e != nil || !report.OriginalCreateIntentVerified || report.RuntimeMetadataPresent || report.OriginalProcessAbsent || report.CgroupAbsenceVerified || report.RecoveryAuthorized {
		t.Fatal(report, e)
	}
	if _, e = rt.ReviewCreateIntent(ctx, createID, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong create pin accepted")
	}
	t.Log("LIVE_V3_PREACTION_INTERRUPTION_PASS")
	rt.Runner = original
	if e = rt.Create(ctx, stopID, dir); e != nil {
		t.Fatal(e)
	}
	if e = rt.Start(ctx, stopID); e != nil {
		t.Fatal(e)
	}
	b, e := rt.CaptureBinding(ctx, stopID, dir)
	if e != nil {
		t.Fatal(e)
	}
	faultStop := &interruptedFixtureRunner{delegate: original.delegate, binary: runtime, root: root, id: stopID, operation: "kill"}
	guard = original
	guard.delegate = faultStop
	rt.Runner = guard
	if e = rt.StopBound(ctx, b); !errors.Is(e, ErrUnresolvedMutation) || len(faultStop.marker) == 0 {
		t.Fatal("post-signal interruption not observed", e)
	}
	rt.Runner = original
	stopPin := volumeDigest(faultStop.marker)
	var review BoundStopReview
	// The original fixture handles SIGTERM; allow bounded ordinary exit.
	deadline := time.Now().Add(5 * time.Second)
	for {
		review, e = rt.ReviewBoundStop(ctx, stopID, stopPin)
		if e == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if e != nil || !review.StoppedMetadataVerified || !review.OriginalProcessAbsent || !review.OriginalCgroupRecorded || !(review.OriginalCgroupEmpty || review.OriginalCgroupPathAbsent) || review.RecoveryAuthorized || review.JournalCleared {
		t.Fatal(review, e)
	}
	if _, e = rt.ReviewBoundStop(ctx, stopID, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong stop pin accepted")
	}
	receipt, e := rt.RecordBoundStopReview(ctx, stopID, stopPin)
	if e != nil || !receipt.ReceiptPersisted || !receipt.RecoveryRequired || receipt.JournalCleared || receipt.RecoveryAuthorized {
		t.Fatal(receipt, e)
	}
	rootDir, e := journalRoot(root)
	if e != nil {
		t.Fatal(e)
	}
	defer rootDir.Close()
	name := "locks/stop-review-" + strings.TrimPrefix(receipt.ReceiptSHA256, "sha256:") + ".json"
	var persisted BoundStopReceipt
	if e = pinnedVolumeEvidence(rootDir, name, receipt.ReceiptSHA256, &persisted); e != nil || persisted.ID != stopID || persisted.JournalSHA256 != stopPin || !completeStopReview(persisted.Review) {
		t.Fatal("receipt readback failed", e)
	}
	if _, e = rt.RecordBoundStopReview(ctx, stopID, stopPin); e == nil {
		t.Fatal("duplicate receipt admitted")
	}
	if _, e = rt.RecordBoundStopReview(ctx, stopID, "sha256:"+strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong receipt source pin admitted")
	}
	t.Log("LIVE_BOUND_STOP_RECEIPT_PASS")
	for _, item := range []struct {
		id  string
		raw []byte
	}{{createID, fault.marker}, {stopID, faultStop.marker}} {
		raw, e := os.ReadFile(filepath.Join(root, "journal", item.id+".pending"))
		if e != nil || !bytes.Equal(raw, item.raw) {
			t.Fatal("original marker changed", e)
		}
	}
	t.Log("LIVE_V4_POST_SIGNAL_INTERRUPTION_PASS", review)
	// Preserve both original markers and the stopped test guest metadata.
	// No repair or journal bypass; this is deliberate retained test evidence.
	t.Log("RECOVERY_FIXTURE_ORIGINAL_MARKERS_RETAINED")
	if os.Getenv("GC_LIVE_STOP_RECONCILIATION") == "1" {
		if os.Getenv("GC_LIVE_RECOVERY_TARGET") != "github-disposable" {
			t.Fatal("disposable runner required")
		}
		for _, pins := range [][2]string{{"sha256:" + strings.Repeat("0", 64), receipt.ReceiptSHA256}, {stopPin, "sha256:" + strings.Repeat("0", 64)}} {
			if got, err := rt.ReconcileCanaryStop(ctx, stopID, pins[0], pins[1]); err == nil || got.JournalCleared {
				t.Fatal("wrong pin accepted", got, err)
			}
		}
		got, err := rt.ReconcileCanaryStop(ctx, stopID, stopPin, receipt.ReceiptSHA256)
		if err != nil || !got.OriginalArchived || !got.JournalCleared || got.RuntimeMutated || got.DeploymentAuthorized {
			t.Fatal(got, err)
		}
		archive := "locks/reconciled-stop-" + strings.TrimPrefix(receipt.ReceiptSHA256, "sha256:") + ".json"
		raw, err := rootDir.ReadFile(archive)
		if err != nil || !bytes.Equal(raw, faultStop.marker) {
			t.Fatal("archive differs", err)
		}
		pending, err := ReadPendingMutation(ctx, root, stopID)
		if err != nil || pending.Pending {
			t.Fatal("pending stop remains", pending, err)
		}
		if _, err = rt.ReconcileCanaryStop(ctx, stopID, stopPin, receipt.ReceiptSHA256); err == nil {
			t.Fatal("replay accepted")
		}
		raw, err = rootDir.ReadFile("journal/" + createID + ".pending")
		if err != nil || !bytes.Equal(raw, fault.marker) {
			t.Fatal("unrelated pending marker changed", err)
		}
		if err = rt.DeleteBound(ctx, b); err != nil {
			t.Fatal("ordinary bound deletion after reconciliation", err)
		}
		t.Log("LIVE_SCOPED_STOP_RECONCILIATION_PASS")
	}
}
