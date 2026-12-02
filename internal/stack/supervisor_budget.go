package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
)

const supervisorBudgetLimit = 2

var errSupervisorCooldown = errors.New("supervisor cooldown not satisfied; no restart")

type supervisorBudgetRecord struct {
	Version          int    `json:"version"`
	Slot             int    `json:"slot"`
	ReceiptSHA256    string `json:"receiptSHA256"`
	StoppedSetSHA256 string `json:"stoppedSetSHA256"`
	PreviousSHA256   string `json:"previousSHA256,omitempty"`
	PolicySHA256     string `json:"policySHA256,omitempty"`
	BootSHA256       string `json:"bootSHA256,omitempty"`
	UptimeNS         int64  `json:"uptimeNS,omitempty"`
}
type budgetObservation struct {
	record supervisorBudgetRecord
	raw    []byte
	info   os.FileInfo
}

func budgetName(slot int) string { return fmt.Sprintf("supervisor-budget-%d.json", slot) }
func observeSupervisorBudget(root *os.Root) ([]budgetObservation, error) {
	var records []budgetObservation
	gap := false
	for slot := 1; slot <= supervisorBudgetLimit; slot++ {
		name := budgetName(slot)
		if _, e := root.Lstat(name); os.IsNotExist(e) {
			gap = true
			continue
		} else if e != nil {
			return nil, e
		}
		if gap {
			return nil, errors.New("supervisor budget gap; manual recovery review required")
		}
		raw, info, e := readPrivateRecord(root, name, 4096)
		if e != nil {
			return nil, errors.New("supervisor budget evidence unavailable")
		}
		var r supervisorBudgetRecord
		if e = json.Unmarshal(raw, &r); e != nil {
			return nil, errors.New("invalid supervisor budget evidence")
		}
		canonical, e := json.Marshal(r)
		previous := ""
		if len(records) > 0 {
			previous = digestBytes(records[len(records)-1].raw)
		}
		if e != nil || !bytes.Equal(raw, canonical) || !validBudgetRecordVersion(r) || r.Slot != slot || !imagePattern.MatchString(r.ReceiptSHA256) || !imagePattern.MatchString(r.StoppedSetSHA256) || r.StoppedSetSHA256 == failureSetKey(r.ReceiptSHA256, nil) || r.PreviousSHA256 != previous {
			return nil, errors.New("invalid supervisor budget evidence")
		}
		if len(records) > 0 {
			prior := records[len(records)-1].record
			if r.Version != prior.Version || r.PolicySHA256 != prior.PolicySHA256 || r.BootSHA256 != prior.BootSHA256 || r.UptimeNS < prior.UptimeNS {
				return nil, errors.New("supervisor policy or clock history changed")
			}
		}
		for _, prior := range records {
			if prior.record.ReceiptSHA256 == r.ReceiptSHA256 {
				return nil, errors.New("duplicate supervised generation")
			}
		}
		records = append(records, budgetObservation{r, raw, info})
	}
	return records, nil
}

// Consume one of two permanent slots under the dedicated session-parent
// lease. No wall-clock expiry or automatic reset, including after restart.
// The scope is this parent, not a host-wide or adversarial same-UID policy.
func consumeSupervisorBudget(ctx context.Context, root *os.Root, receipt, failedSet string) (func() error, int, error) {
	return consumeSupervisorBudgetPolicy(ctx, root, receipt, failedSet, nil, nil)
}
func consumeSupervisorBudgetPolicy(ctx context.Context, root *os.Root, receipt, failedSet string, policy *SupervisorPolicy, clock func() (supervisorClock, error)) (func() error, int, error) {
	if ctx == nil || root == nil || !imagePattern.MatchString(receipt) || !imagePattern.MatchString(failedSet) || failedSet == failureSetKey(receipt, nil) {
		return nil, 0, errors.New("exact supervisor budget evidence required")
	}
	if e := ctx.Err(); e != nil {
		return nil, 0, e
	}
	records, e := observeSupervisorBudget(root)
	if e != nil {
		return nil, 0, e
	}
	used := len(records)
	for _, r := range records {
		if r.record.ReceiptSHA256 == receipt {
			return nil, used, errors.New("supervisor generation already consumed budget")
		}
	}
	limit := supervisorBudgetLimit
	record := supervisorBudgetRecord{Version: 1, Slot: used + 1, ReceiptSHA256: receipt, StoppedSetSHA256: failedSet}
	if policy != nil {
		if !policy.valid() || clock == nil {
			return nil, used, errors.New("invalid pinned supervisor policy")
		}
		limit = policy.MaxAttempts
		record.Version = 2
		record.PolicySHA256 = policy.digest()
		c, err := clock()
		if err != nil || !imagePattern.MatchString(c.boot) || c.uptime <= 0 {
			return nil, used, errors.New("supervisor monotonic clock unavailable")
		}
		record.BootSHA256 = c.boot
		record.UptimeNS = int64(c.uptime)
	}
	for _, prior := range records {
		if record.Version != prior.record.Version || record.PolicySHA256 != prior.record.PolicySHA256 || record.BootSHA256 != prior.record.BootSHA256 {
			return nil, used, errors.New("supervisor policy or boot changed; manual recovery review required")
		}
	}
	if used >= limit {
		return nil, used, errors.New("supervisor restart budget exhausted; manual recovery review required")
	}
	previous := ""
	if used > 0 {
		previous = digestBytes(records[used-1].raw)
	}
	if policy != nil && used > 0 {
		elapsed := record.UptimeNS - records[used-1].record.UptimeNS
		if elapsed < int64(policy.CooldownSeconds)*1000000000+10000000 {
			return nil, used, errSupervisorCooldown
		}
	}
	record.PreviousSHA256 = previous
	raw, e := json.Marshal(record)
	if e != nil {
		return nil, used, e
	}
	if e = ctx.Err(); e != nil {
		return nil, used, e
	}
	f, e := root.OpenFile(budgetName(used+1), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, used, e
	}
	used++
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return nil, used, errors.New("supervisor budget write incomplete; preserve evidence")
	}
	if e = syncDirectory(root); e != nil {
		return nil, used, errors.New("supervisor budget durability uncertain; preserve evidence")
	}
	after, e := observeSupervisorBudget(root)
	if e != nil || len(after) != used || !bytes.Equal(after[used-1].raw, raw) {
		return nil, used, errors.New("supervisor budget readback differs")
	}
	for i, old := range records {
		if !samePrivateRecord(old.info, after[i].info) || !bytes.Equal(old.raw, after[i].raw) {
			return nil, used, errors.New("supervisor budget history changed")
		}
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		current, e := observeSupervisorBudget(root)
		if e != nil || len(current) != len(after) {
			return errors.New("supervisor budget changed; preserve evidence")
		}
		for i, r := range after {
			if !samePrivateRecord(r.info, current[i].info) || !bytes.Equal(r.raw, current[i].raw) {
				return errors.New("supervisor budget changed; preserve evidence")
			}
		}
		return nil
	}
	if e = check(); e != nil {
		return nil, used, e
	}
	return check, used, nil
}
