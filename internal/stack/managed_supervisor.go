package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GoreeCloud/containers/internal/engine"
)

// ManagedSupervisorAdmission is an immutable, independently pinned startup
// contract for an explicitly selected same-boot monitoring invocation.
type ManagedSupervisorAdmission struct {
	Version          int    `json:"version"`
	Spec             string `json:"spec"`
	Admission        string `json:"admission"`
	AdmissionSHA256  string `json:"admissionSHA256"`
	Store            string `json:"store"`
	Session          string `json:"session"`
	ReceiptSHA256    string `json:"receiptSHA256"`
	MappingStore     string `json:"mappingStore"`
	CheckpointSHA256 string `json:"checkpointSHA256"`
	BootSHA256       string `json:"bootSHA256"`
	CgroupSHA256     string `json:"cgroupSHA256"`
	Threshold        int    `json:"threshold"`
	IntervalSeconds  int    `json:"intervalSeconds"`
	WindowSeconds    int    `json:"windowSeconds"`
}

func parseManagedSupervisor(raw []byte, pin string) (ManagedSupervisorAdmission, error) {
	var a ManagedSupervisorAdmission
	if len(raw) < 1 || len(raw) > 8192 || !imagePattern.MatchString(pin) || digestBytes(raw) != pin {
		return a, errors.New("managed supervisor admission digest mismatch")
	}
	// Enforce one canonical JSON representation; this also rejects duplicate
	// fields, aliases, trailing content and unknown keys.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&a); e != nil {
		return a, errors.New("invalid managed supervisor admission")
	}
	var extra any
	if e := dec.Decode(&extra); e != io.EOF {
		return a, errors.New("unexpected managed supervisor content")
	}
	canonical, e := json.Marshal(a)
	if e != nil || !bytes.Equal(canonical, raw) {
		return a, errors.New("canonical managed supervisor JSON required")
	}
	if a.Version != 1 || a.Threshold < 2 || a.Threshold > 5 || a.IntervalSeconds < 1 || a.IntervalSeconds > 5 || a.WindowSeconds < 10 || a.WindowSeconds > 3600 {
		return a, errors.New("invalid managed supervisor bounds")
	}
	for _, p := range []string{a.Spec, a.Admission, a.Store, a.Session, a.MappingStore} {
		if len(p) > 1024 || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return a, errors.New("clean absolute managed supervisor paths required")
		}
	}
	if !localSessionName.MatchString(filepath.Base(a.Session)) {
		return a, errors.New("invalid managed session")
	}
	for _, p := range []string{a.AdmissionSHA256, a.ReceiptSHA256, a.CheckpointSHA256, a.BootSHA256, a.CgroupSHA256} {
		if !imagePattern.MatchString(p) {
			return a, errors.New("independent managed supervisor pins required")
		}
	}
	return a, nil
}
func loadManagedSupervisor(path, pin string) (ManagedSupervisorAdmission, error) {
	var a ManagedSupervisorAdmission
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return a, errors.New("absolute private service admission required")
	}
	parent := filepath.Dir(path)
	info, e := privateExerciseDir(parent)
	if e != nil {
		return a, e
	}
	r, e := os.OpenRoot(parent)
	if e != nil {
		return a, e
	}
	defer r.Close()
	now, e := r.Stat(".")
	if e != nil || !os.SameFile(info, now) {
		return a, errors.New("managed admission parent changed")
	}
	raw, i, e := readPrivateRecord(r, filepath.Base(path), 8192)
	if e != nil {
		return a, e
	}
	a, e = parseManagedSupervisor(raw, pin)
	if e != nil {
		return a, e
	}
	again, j, e := readPrivateRecord(r, filepath.Base(path), 8192)
	current, err := privateExerciseDir(parent)
	if e != nil || err != nil || !os.SameFile(info, current) || !samePrivateRecord(i, j) || !bytes.Equal(raw, again) {
		return a, errors.New("managed admission changed")
	}
	return a, nil
}
func checkManagedContext(a ManagedSupervisorAdmission, boot, cgroup string) error {
	if !imagePattern.MatchString(boot) || !imagePattern.MatchString(cgroup) || a.BootSHA256 != boot || a.CgroupSHA256 != cgroup {
		return errors.New("managed supervisor boot or cgroup mismatch; recovery review required")
	}
	return nil
}
func managedContext(a ManagedSupervisorAdmission) error {
	clock, e := readSupervisorClock()
	if e != nil {
		return e
	}
	f, e := os.Open("/proc/self/cgroup")
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(raw) > 4096 || !bytes.HasPrefix(raw, []byte("0::/")) || bytes.Count(raw, []byte{10}) != 1 || raw[len(raw)-1] != 10 {
		return errors.New("unified cgroup observation required")
	}
	return checkManagedContext(a, clock.boot, digestBytes(raw))
}
func RunManagedSupervisor(ctx context.Context, path, pin, binary string, emit func(ContinuousEvent) error) error {
	if ctx == nil || emit == nil || os.Geteuid() == 0 {
		return errors.New("nonroot managed supervisor context required")
	}
	a, e := loadManagedSupervisor(path, pin)
	if e != nil {
		return e
	}
	if e = managedContext(a); e != nil {
		return e
	}
	if e = engine.VerifyManagedStaging(ctx); e != nil {
		return e
	}
	if e = engine.TrustedRuntimeBinary(binary); e != nil {
		return e
	}
	s, e := Load(a.Spec)
	if e != nil {
		return e
	}
	bounded, cancel := context.WithTimeout(ctx, time.Duration(a.WindowSeconds)*time.Second)
	defer cancel()
	return ResumeContinuousLocal(bounded, s, a.Admission, a.AdmissionSHA256, a.Store, a.Session, a.ReceiptSHA256, binary, a.MappingStore, a.CheckpointSHA256, a.Threshold, time.Duration(a.IntervalSeconds)*time.Second, emit)
}
