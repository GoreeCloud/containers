package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"syscall"
)

const supervisorAttemptName = "supervisor-attempt.json"

type supervisorAttemptRecord struct {
	Version          int    `json:"version"`
	ReceiptSHA256    string `json:"receiptSHA256"`
	StoppedSetSHA256 string `json:"stoppedSetSHA256"`
}

// recordSupervisorAttempt must be called under the original session and
// mapping leases after the complete stopped set is independently verified.
// One attempt per generation, including interrupted or incomplete writes.
// This record is never automatically removed; explicit manual recovery
// remains governed by the existing receipt, journal and stop-intent checks.
func recordSupervisorAttempt(ctx context.Context, root *os.Root, receipt, failedSet string) (func() error, error) {
	if ctx == nil || root == nil || !imagePattern.MatchString(receipt) || !imagePattern.MatchString(failedSet) || failedSet == failureSetKey(receipt, nil) {
		return nil, errors.New("exact supervised failure set required")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if _, e := root.Lstat(supervisorAttemptName); !os.IsNotExist(e) {
		return nil, errors.New("supervisor attempt already recorded or uncertain; manual recovery review required")
	}
	raw, e := json.Marshal(supervisorAttemptRecord{1, receipt, failedSet})
	if e != nil {
		return nil, e
	}
	f, e := root.OpenFile(supervisorAttemptName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return nil, errors.New("supervisor attempt incomplete; preserve evidence")
	}
	if e = syncDirectory(root); e != nil {
		return nil, errors.New("supervisor attempt durability uncertain; preserve evidence")
	}
	confirmed, info, e := readPrivateRecord(root, supervisorAttemptName, 4096)
	if e != nil || !bytes.Equal(raw, confirmed) {
		return nil, errors.New("supervisor attempt readback mismatch; preserve evidence")
	}
	verify := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		current, now, e := readPrivateRecord(root, supervisorAttemptName, 4096)
		if e != nil || !samePrivateRecord(info, now) || !bytes.Equal(raw, current) {
			return errors.New("supervisor attempt changed; preserve evidence")
		}
		return nil
	}
	if e = verify(); e != nil {
		return nil, e
	}
	return verify, nil
}
