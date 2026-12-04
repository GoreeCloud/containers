package stack

import (
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"
)

// SupervisorPolicy is optional and included in the independently pinned
// exercise admission. It can narrow the permanent parent budget, not extend it.
type SupervisorPolicy struct {
	MaxAttempts     int `json:"maxAttempts"`
	CooldownSeconds int `json:"cooldownSeconds"`
}

func (p SupervisorPolicy) valid() bool {
	return p.MaxAttempts >= 1 && p.MaxAttempts <= supervisorBudgetLimit && p.CooldownSeconds >= 1 && p.CooldownSeconds <= 300
}
func (p SupervisorPolicy) digest() string { raw, _ := json.Marshal(p); return digestBytes(raw) }
func validBudgetRecordVersion(r supervisorBudgetRecord) bool {
	switch r.Version {
	case 1:
		return r.PolicySHA256 == "" && r.BootSHA256 == "" && r.UptimeNS == 0
	case 2:
		return imagePattern.MatchString(r.PolicySHA256) && imagePattern.MatchString(r.BootSHA256) && r.UptimeNS > 0
	default:
		return false
	}
}

type supervisorClock struct {
	boot   string
	uptime time.Duration
}

var uptimePattern = regexp.MustCompile(`^[0-9]{1,12}\.[0-9]{2}$`)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\n$`)

func readSupervisorClock() (supervisorClock, error) {
	var c supervisorClock
	a, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || !bootPattern.Match(a) {
		return c, errors.New("invalid boot identity")
	}
	raw, e := os.ReadFile("/proc/uptime")
	fields := strings.Fields(string(raw))
	if e != nil || len(raw) > 128 || len(fields) != 2 || !uptimePattern.MatchString(fields[0]) {
		return c, errors.New("invalid kernel uptime")
	}
	elapsed, e := time.ParseDuration(fields[0] + "s")
	if e != nil || elapsed <= 0 {
		return c, errors.New("invalid kernel uptime")
	}
	b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || string(a) != string(b) {
		return c, errors.New("boot identity changed")
	}
	return supervisorClock{digestBytes(a), elapsed}, nil
}
