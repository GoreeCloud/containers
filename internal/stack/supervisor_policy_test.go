package stack

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPinnedSupervisorPolicyCooldown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := acquireLocalLease(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	defer l.close()
	policy := &SupervisorPolicy{2, 10}
	boot := "sha256:" + strings.Repeat("d", 64)
	elapsed := time.Minute
	clock := func() (supervisorClock, error) { return supervisorClock{boot, elapsed}, nil }
	attempt := func(pin string, p *SupervisorPolicy) (int, error) {
		_, n, e := consumeSupervisorBudgetPolicy(context.Background(), l.root, pin, failureSetKey(pin, []string{"fixture"}), p, clock)
		return n, e
	}
	a := "sha256:" + strings.Repeat("a", 64)
	b := "sha256:" + strings.Repeat("b", 64)
	c := "sha256:" + strings.Repeat("c", 64)
	if n, e := attempt(a, policy); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if n, e := attempt(b, nil); e == nil || n != 1 {
		t.Fatal("policy downgrade", n, e)
	}
	if n, e := attempt(b, &SupervisorPolicy{2, 1}); e == nil || n != 1 {
		t.Fatal("policy changed", n, e)
	}
	elapsed += 10 * time.Second
	if n, e := attempt(b, policy); e == nil || n != 1 {
		t.Fatal("rounded clock boundary accepted", n, e)
	}
	elapsed += time.Second
	boot = "sha256:" + strings.Repeat("e", 64)
	if n, e := attempt(b, policy); e == nil || n != 1 {
		t.Fatal("boot changed", n, e)
	}
	boot = "sha256:" + strings.Repeat("d", 64)
	if n, e := attempt(b, policy); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	if n, e := attempt(c, policy); e == nil || n != 2 {
		t.Fatal("third attempt admitted", n, e)
	}
}
func TestPinnedSupervisorPolicyLimitAndLegacy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	for _, legacy := range []bool{false, true} {
		p := t.TempDir()
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
		l, e := acquireLocalLease(context.Background(), p)
		if e != nil {
			t.Fatal(e)
		}
		policy := &SupervisorPolicy{1, 1}
		c := func() (supervisorClock, error) {
			return supervisorClock{"sha256:" + strings.Repeat("d", 64), time.Minute}, nil
		}
		a := testSupervisorPin
		b := "sha256:" + strings.Repeat("b", 64)
		var first *SupervisorPolicy
		if !legacy {
			first = policy
		}
		if n, e := func() (int, error) {
			_, n, e := consumeSupervisorBudgetPolicy(context.Background(), l.root, a, failureSetKey(a, []string{"fixture"}), first, c)
			return n, e
		}(); e != nil || n != 1 {
			t.Fatal(n, e)
		}
		if _, n, e := consumeSupervisorBudgetPolicy(context.Background(), l.root, b, failureSetKey(b, []string{"fixture"}), policy, c); e == nil || n != 1 {
			t.Fatal("second attempt or legacy upgrade accepted", n, e)
		}
		l.close()
	}
}
func TestSupervisorClockActual(t *testing.T) {
	a, e := readSupervisorClock()
	if e != nil {
		t.Fatal(e)
	}
	b, e := readSupervisorClock()
	if e != nil || a.boot != b.boot || b.uptime < a.uptime {
		t.Fatal(a, b, e)
	}
}

func TestSupervisorPolicyAdmissionPin(t *testing.T) {
	s, p := exerciseSpec(t)
	a := ExerciseAdmission{PlanSHA256: p.PlanSHA256, SupervisorPolicy: &SupervisorPolicy{2, 20}}
	for _, w := range p.StartWaves {
		for _, i := range w.Instances {
			a.Instances = append(a.Instances, ExerciseInput{ID: i.ID, ManifestSize: 1024, ConfigFile: "/private/config.json", ConfigSHA256: testSupervisorPin, EntrypointSHA256: testSupervisorPin})
		}
	}
	raw, e := json.Marshal(a)
	if e != nil {
		t.Fatal(e)
	}
	pin := digestBytes(raw)
	actual, _, e := parseExercise(s, raw, pin)
	if e != nil || actual.SupervisorPolicy == nil || *actual.SupervisorPolicy != *a.SupervisorPolicy {
		t.Fatal(actual, e)
	}
	for _, policy := range []SupervisorPolicy{{0, 20}, {3, 20}, {2, 0}, {2, 301}} {
		a.SupervisorPolicy = &policy
		raw, _ = json.Marshal(a)
		if _, _, e = parseExercise(s, raw, digestBytes(raw)); e == nil {
			t.Fatal("invalid policy accepted", policy)
		}
	}
	a.SupervisorPolicy = &SupervisorPolicy{1, 20}
	raw, _ = json.Marshal(a)
	if _, _, e = parseExercise(s, raw, pin); e == nil {
		t.Fatal("changed policy admitted under old pin")
	}
}
