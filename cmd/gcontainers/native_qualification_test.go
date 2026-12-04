package main

import (
	"bufio"
	"context"
	"strings"
	"testing"

	"github.com/GoreeCloud/containers/internal/stack"
)

func TestNativeQualificationGrammar(t *testing.T) {
	w := "/tmp/gc-vps-canary.Abcd1234"
	pin := "sha256:" + strings.Repeat("a", 64)
	s := "stack-exercise-123"
	valid := [][]string{
		{"import", w, "layer", pin, "1", "--confirm-local"},
		{"start", w, pin, "--confirm-local"},
		{"status", w, s, pin},
		{"stop", w, s, pin, "--confirm-local"},
		{"stop", w, s, pin, "--confirm-local", "--observe"},
		{"review-partial", w, s, pin, pin, pin},
		{"rollback-partial", w, s, pin, pin, pin, pin, "--confirm-local"},
	}
	for _, args := range valid {
		if err := nativeGrammar(args); err != nil {
			t.Fatal(args, err)
		}
	}
	invalid := [][]string{
		{"start", w, pin}, {"start", w, pin, "--experimental"},
		{"start", w + "/../other", pin, "--confirm-local"}, {"start", "/tmp", pin, "--confirm-local"},
		{"start", w, "bad", "--confirm-local"}, {"stop", w, "../outside", pin, "--confirm-local"},
		{"stop", w, s, pin}, {"stop", w, s, pin, "--observe", "--confirm-local"}, {"stop", w, s, pin, "--confirm-local", "--unknown"}, {"resume-stop", w, s, pin, "--confirm-local", "--observe"}, {"import", w, "../layer", pin, "1", "--confirm-local"},
		{"import", w, "layer", pin, "0", "--confirm-local"}, {"import", w, "layer", pin, "33554433", "--confirm-local"},
		{"import", w, "layer", pin, "1", "--experimental"}, {"serve", w}, {"apply", w},
		{"review-partial", w, s, pin, pin}, {"rollback-partial", w, s, pin, pin, pin},
	}
	for _, args := range invalid {
		if nativeGrammar(args) == nil {
			t.Fatal("accepted", args)
		}
	}
}

func TestNativeQualificationScopeBinding(t *testing.T) {
	w := "/tmp/gc-vps-canary.Abcd1234"
	for _, raw := range []string{
		"0::/user.slice/user-1000.slice/gc-containers-canary-native-Abcd1234.scope/launcher\n",
	} {
		if !nativeScopeMatches(raw, w) {
			t.Fatal("refused matching scope", raw)
		}
	}
	for _, raw := range []string{
		"0::/user.slice/gc-containers-canary-native-Wrong123.scope/launcher\n",
		"0::/user.slice/gc-containers-canary-native-Abcd1234.scope/guest\n",
		"0::/user.slice/gc-containers-canary-native-Abcd1234.service/launcher\n",
		"0::/user.slice/gc-containers-canary-native-Abcd1234.scope/launcher/../launcher\n",
		"0::/user.slice/gc-containers-canary-native-Abcd1234.scope/launcher\n1::/other\n",
	} {
		if nativeScopeMatches(raw, w) {
			t.Fatal("accepted wrong scope", raw)
		}
	}
}

func TestNativeQualificationPlanLimits(t *testing.T) {
	a := stack.ExerciseAdmission{}
	p := stack.InstancePlan{InstanceCount: 1, StartWaves: []stack.InstanceWave{{Instances: []stack.Instance{{CPUMilli: 500, MemoryBytes: 64 << 20}}}}}
	if err := nativePlanAllowed(a, p); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 4} {
		q := p
		q.InstanceCount = n
		if nativePlanAllowed(a, q) == nil {
			t.Fatal("count accepted", n)
		}
	}
	q := p
	q.SecretReferenceCount = 1
	if nativePlanAllowed(a, q) == nil {
		t.Fatal("secret accepted")
	}
	a.DependencyHealthHelperSHA256 = "pin"
	if nativePlanAllowed(a, p) == nil {
		t.Fatal("health helper accepted")
	}
	a.DependencyHealthHelperSHA256 = ""
	p.StartWaves[0].Instances[0].HTTPHealth = &stack.HTTPHealth{}
	if nativePlanAllowed(a, p) == nil {
		t.Fatal("socket profile accepted")
	}
	p.StartWaves[0].Instances[0].HTTPHealth = nil
	p.StartWaves[0].Instances[0].CPUMilli = 501
	if nativePlanAllowed(a, p) == nil {
		t.Fatal("cpu limit accepted")
	}
}

func TestNativeQualificationAcknowledgement(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	for _, value := range []string{pin + "\n", pin + "\n" + pin + "\n"} {
		if err := nativeAck(context.Background(), bufio.NewReaderSize(strings.NewReader(value), 128), pin); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"", pin, pin + "x\n", strings.Repeat("a", 300) + "\n", "wrong\n"} {
		if err := nativeAck(context.Background(), bufio.NewReaderSize(strings.NewReader(value), 128), pin); err == nil {
			t.Fatal("invalid acknowledgement accepted")
		}
	}
}
