package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
)

const supervisorCheckpointName = "supervisor-checkpoint.json"

type supervisorCheckpoint struct {
	Version         int    `json:"version"`
	Session         string `json:"session"`
	ReceiptSHA256   string `json:"receiptSHA256"`
	PlanSHA256      string `json:"planSHA256"`
	AdmissionSHA256 string `json:"admissionSHA256"`
	MappingStore    string `json:"mappingStore"`
	BootSHA256      string `json:"bootSHA256"`
}

// Called only while the exact session and mapping leases are held.
// A partial record cannot be replaced or used to resume.
func ensureSupervisorCheckpoint(root *os.Root, cp supervisorCheckpoint, pin string, create bool) (string, error) {
	raw, e := json.Marshal(cp)
	if e != nil {
		return "", e
	}
	digest := digestBytes(raw)
	if !create && (!imagePattern.MatchString(pin) || pin != digest) {
		return "", errors.New("independent supervisor checkpoint pin mismatch")
	}
	if _, e = root.Lstat(supervisorCheckpointName); os.IsNotExist(e) && create {
		if e = writePrelaunchRecord(root, supervisorCheckpointName, raw); e != nil {
			return "", errors.New("supervisor checkpoint incomplete; preserve evidence")
		}
	} else if e != nil {
		return "", errors.New("supervisor checkpoint unavailable")
	}
	a, i, e := readPrivateRecord(root, supervisorCheckpointName, 4096)
	if e != nil || !bytes.Equal(raw, a) {
		return "", errors.New("supervisor checkpoint differs; preserve evidence")
	}
	b, j, e := readPrivateRecord(root, supervisorCheckpointName, 4096)
	if e != nil || !samePrivateRecord(i, j) || !bytes.Equal(a, b) {
		return "", errors.New("supervisor checkpoint changed")
	}
	return digest, nil
}

// ReviewSupervisorCheckpoint is observational only. It requires independent
// original admission, receipt and checkpoint pins, current boot and active
// live bindings. It never adopts, launches, or resets a restart budget.
func ReviewSupervisorCheckpoint(ctx context.Context, s Spec, admission, pin, dir, receipt, mapping, checkpoint, binary string) (LocalSessionReport, error) {
	r := LocalSessionReport{ReadOnly: true, RecoveryReviewRequired: true}
	if !imagePattern.MatchString(checkpoint) {
		return r, errors.New("exact checkpoint pin required")
	}
	a, p, _, e := LoadExercise(s, admission, pin)
	if e != nil {
		return r, e
	}
	if a.SupervisorPolicy == nil {
		return r, errors.New("pinned supervisor policy required")
	}
	return manageLocalWithPolicy(ctx, dir, receipt, binary, localSupervisorRecoveryReview, nil, nil, nil, &restartReview{plan: p.PlanSHA256, admission: pin, mapping: mapping, checkpointPin: checkpoint})
}
