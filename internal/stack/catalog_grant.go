package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/GoreeCloud/containers/internal/engine"
)

// CatalogGrant is a locally approved, exact, single-use staging operation.
// This is not a GoreeCloud Identity grant or publisher signature.
type CatalogGrant struct {
	Version         int    `json:"version"`
	Action          string `json:"action"`
	Catalog         string `json:"catalog"`
	CatalogSHA256   string `json:"catalogSHA256"`
	Application     string `json:"application"`
	OperationSHA256 string `json:"operationSHA256"`
	Admission       string `json:"admission"`
	AdmissionSHA256 string `json:"admissionSHA256"`
	StoreOrSession  string `json:"storeOrSession"`
	ParentOrReceipt string `json:"parentOrReceipt"`
	Mapping         string `json:"mapping"`
	ClientSHA256    string `json:"clientSHA256"`
	BootSHA256      string `json:"bootSHA256"`
	CgroupSHA256    string `json:"cgroupSHA256"`
}
type CatalogGrantResult struct {
	Completed              bool `json:"completed"`
	RecoveryReviewRequired bool `json:"recoveryReviewRequired"`
	DeploymentAuthorized   bool `json:"deploymentAuthorized"`
}

func parseCatalogGrant(raw []byte, pin string) (CatalogGrant, error) {
	var g CatalogGrant
	if len(raw) == 0 || len(raw) > 8192 || !imagePattern.MatchString(pin) || digestBytes(raw) != pin || strictAuditJSON(raw, &g) != nil {
		return g, errors.New("invalid catalog grant")
	}
	canonical, e := json.Marshal(g)
	if e != nil || !bytes.Equal(canonical, raw) || g.Version != 1 || (g.Action != "install" && g.Action != "uninstall") {
		return g, errors.New("canonical single-operation grant required")
	}
	paths := []string{g.Catalog, g.Admission, g.StoreOrSession, g.Mapping}
	if g.Action == "install" {
		paths = append(paths, g.ParentOrReceipt)
	} else if !imagePattern.MatchString(g.ParentOrReceipt) {
		return g, errors.New("exact receipt pin required")
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 1024 || strings.ContainsAny(p, "\x00\r\n") {
			return g, errors.New("private absolute grant paths required")
		}
	}
	for _, p := range []string{g.CatalogSHA256, g.OperationSHA256, g.AdmissionSHA256, g.ClientSHA256, g.BootSHA256, g.CgroupSHA256} {
		if !imagePattern.MatchString(p) {
			return g, errors.New("exact grant pins required")
		}
	}
	return g, nil
}
func reviewGrant(l *localLease, path, pin, client string) (CatalogGrant, error) {
	var g CatalogGrant
	if e := l.check(); e != nil {
		return g, e
	}
	if filepath.Dir(path) != l.parent || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return g, errors.New("invalid grant path")
	}
	raw, i, e := readPrivateRecord(l.root, filepath.Base(path), 8192)
	if e != nil {
		return g, e
	}
	g, e = parseCatalogGrant(raw, pin)
	if e != nil {
		return g, e
	}
	if g.ClientSHA256 != client {
		return g, errors.New("grant client mismatch")
	}
	if e = managedContext(ManagedSupervisorAdmission{BootSHA256: g.BootSHA256, CgroupSHA256: g.CgroupSHA256}); e != nil {
		return g, e
	}
	p, s, e := reviewCatalogOperation(g.Catalog, g.CatalogSHA256, g.Application, g.Action, g.OperationSHA256)
	if e != nil {
		return g, e
	}
	_, ip, _, e := LoadExercise(s, g.Admission, g.AdmissionSHA256)
	if e != nil || ip.PlanSHA256 != p.Application.InstancePlanSHA256 {
		return g, errors.New("grant admission mismatch")
	}
	again, j, e := readPrivateRecord(l.root, filepath.Base(path), 8192)
	if e != nil || !samePrivateRecord(i, j) || !bytes.Equal(raw, again) {
		return g, errors.New("grant changed")
	}
	return g, l.check()
}

// Consume an immutable grant before any workload operation. Retain the
// original intent even on cancellation or failure. Never replay automatically.
func ExecuteCatalogGrant(ctx context.Context, path, pin, client, binary string) (CatalogGrantResult, error) {
	r := CatalogGrantResult{RecoveryReviewRequired: true}
	if ctx == nil || os.Geteuid() == 0 || !imagePattern.MatchString(pin) {
		return r, errors.New("nonroot pinned grant required")
	}
	if e := engine.VerifyManagedStaging(ctx); e != nil {
		return r, e
	}
	l, e := acquireNamedLocalLease(ctx, filepath.Dir(path), "catalog-grant.lock", true)
	if e != nil {
		return r, e
	}
	defer l.close()
	g, e := reviewGrant(l, path, pin, client)
	if e != nil {
		return r, e
	}
	marker := "grant-" + pin[7:] + "-intent"
	result := "grant-" + pin[7:] + "-result.json"
	for _, n := range []string{marker, result} {
		if _, e = l.root.Lstat(n); !os.IsNotExist(e) {
			return r, errors.New("grant already consumed or uncertain")
		}
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	if e = writePrelaunchRecord(l.root, marker, []byte(pin+"\n")); e != nil {
		return r, e
	}
	actualIntent, _, e := readPrivateRecord(l.root, marker, 128)
	if e != nil || string(actualIntent) != pin+"\n" || l.check() != nil {
		return r, errors.New("grant intent not verified")
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	var report any
	if g.Action == "install" {
		v, err := InstallCatalogLocal(ctx, g.Catalog, g.CatalogSHA256, g.Application, g.OperationSHA256, g.Admission, g.AdmissionSHA256, g.StoreOrSession, g.ParentOrReceipt, binary, g.Mapping)
		report = v
		e = err
		r.Completed = e == nil && v.AllRunningObserved && v.AllDelegatedEvidenceObserved && !v.RecoveryReviewRequired
	} else {
		v, err := UninstallCatalogLocal(ctx, g.Catalog, g.CatalogSHA256, g.Application, g.OperationSHA256, g.Admission, g.AdmissionSHA256, g.StoreOrSession, g.ParentOrReceipt, binary, g.Mapping)
		report = v
		e = err
		r.Completed = e == nil && v.CleanupVerified && !v.RecoveryReviewRequired
	}
	r.RecoveryReviewRequired = !r.Completed
	raw, err := json.Marshal(struct {
		GrantSHA256 string             `json:"grantSHA256"`
		Outcome     CatalogGrantResult `json:"outcome"`
		Report      any                `json:"report"`
	}{pin, r, report})
	if err != nil || l.check() != nil || writePrelaunchRecord(l.root, result, raw) != nil {
		return CatalogGrantResult{RecoveryReviewRequired: true}, errors.New("grant result uncertain; preserve intent")
	}
	actual, _, err := readPrivateRecord(l.root, result, 64<<10)
	if err != nil || !bytes.Equal(raw, actual) || l.check() != nil {
		return CatalogGrantResult{RecoveryReviewRequired: true}, errors.New("grant result not verified")
	}
	if !r.Completed {
		return r, errors.New("operation incomplete; review private evidence")
	}
	return r, nil
}

// CatalogGrantEvidence reports recorded evidence, never live workload state.
type CatalogGrantEvidence struct {
	ReadOnly               bool `json:"readOnly"`
	IntentPresent          bool `json:"intentPresent"`
	ResultPresent          bool `json:"resultPresent"`
	RecordedCompleted      bool `json:"recordedCompleted"`
	RecoveryReviewRequired bool `json:"recoveryReviewRequired"`
	LiveStateVerified      bool `json:"liveStateVerified"`
	ReplayAuthorized       bool `json:"replayAuthorized"`
}

func ReviewCatalogGrantEvidence(ctx context.Context, path, pin string) (CatalogGrantEvidence, error) {
	r := CatalogGrantEvidence{ReadOnly: true, RecoveryReviewRequired: true}
	if ctx == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !imagePattern.MatchString(pin) {
		return r, errors.New("exact private grant required")
	}
	l, e := acquireNamedLocalLease(ctx, filepath.Dir(path), "catalog-grant.lock", true)
	if e != nil {
		return r, e
	}
	defer l.close()
	raw, info, e := readPrivateRecord(l.root, filepath.Base(path), 8192)
	if e != nil {
		return r, e
	}
	g, e := parseCatalogGrant(raw, pin)
	if e != nil {
		return r, e
	}
	marker := "grant-" + pin[7:] + "-intent"
	result := "grant-" + pin[7:] + "-result.json"
	evidence := map[string][]byte{}
	identities := map[string]os.FileInfo{}
	for _, name := range []string{marker, result} {
		if _, err := l.root.Lstat(name); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return r, err
		}
		b, i, err := readPrivateRecord(l.root, name, 64<<10)
		if err != nil {
			return r, err
		}
		evidence[name] = b
		identities[name] = i
	}
	r.IntentPresent = evidence[marker] != nil
	r.ResultPresent = evidence[result] != nil
	if r.IntentPresent && string(evidence[marker]) != pin+"\n" {
		return r, errors.New("invalid intent")
	}
	if r.ResultPresent {
		if !r.IntentPresent {
			return r, errors.New("result without intent")
		}
		var v struct {
			GrantSHA256 string             `json:"grantSHA256"`
			Outcome     CatalogGrantResult `json:"outcome"`
			Report      json.RawMessage    `json:"report"`
		}
		if strictAuditJSON(evidence[result], &v) != nil || v.GrantSHA256 != pin || v.Outcome.DeploymentAuthorized || v.Outcome.Completed == v.Outcome.RecoveryReviewRequired {
			return r, errors.New("invalid recorded outcome")
		}
		if g.Action == "install" {
			var a ExerciseReport
			if strictAuditJSON(v.Report, &a) != nil || v.Outcome.Completed && (!a.AllRunningObserved || !a.AllDelegatedEvidenceObserved || a.RecoveryReviewRequired || a.AdmissionSHA256 != g.AdmissionSHA256 || filepath.Dir(a.SessionDirectory) != g.ParentOrReceipt || !imagePattern.MatchString(a.ReceiptSHA256)) {
				return r, errors.New("invalid recorded install")
			}
		} else {
			var a LocalSessionReport
			if strictAuditJSON(v.Report, &a) != nil || v.Outcome.Completed && (!a.CleanupVerified || a.RecoveryReviewRequired || a.ReceiptSHA256 != g.ParentOrReceipt) {
				return r, errors.New("invalid recorded removal")
			}
		}
		r.RecordedCompleted = v.Outcome.Completed
	}
	again, j, e := readPrivateRecord(l.root, filepath.Base(path), 8192)
	if e != nil || !samePrivateRecord(info, j) || !bytes.Equal(raw, again) {
		return r, errors.New("grant changed")
	}
	for _, name := range []string{marker, result} {
		if evidence[name] == nil {
			if _, err := l.root.Lstat(name); os.IsNotExist(err) {
				continue
			}
			return r, errors.New("grant evidence appeared")
		}
		b, i, e := readPrivateRecord(l.root, name, 64<<10)
		if e != nil || evidence[name] == nil || !samePrivateRecord(identities[name], i) || !bytes.Equal(evidence[name], b) {
			return r, errors.New("grant evidence changed")
		}
	}
	if e = l.check(); e != nil {
		return r, e
	}
	r.RecoveryReviewRequired = r.IntentPresent && !r.RecordedCompleted
	return r, ctx.Err()
}
