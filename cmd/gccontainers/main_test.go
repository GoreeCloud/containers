package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolate makes sure no test can reach a real engine.
func isolate(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", d)
	t.Setenv("XDG_DATA_HOME", d)
	t.Setenv("PATH", d)
}

func code(err error) int {
	var e exitError
	if err == nil {
		return 0
	} else if errors.As(err, &e) {
		return e.code
	}
	return exitFailed
}

func TestUsage(t *testing.T) {
	isolate(t)
	for args, want := range map[string]int{
		"":                          0,
		"help":                      0,
		"--help":                    0,
		"version --json":            0,
		"dance":                     exitUsage,
		"engine":                    exitUsage,
		"engine dance":              exitUsage,
		"run":                       exitUsage,
		"run a b":                   exitUsage,
		"list extra":                exitUsage,
		"--colour list":             exitUsage,
		"remove --force web":        exitUsage,
		"inspect ../etc":            exitUsage,
		"logs /etc/passwd":          exitUsage,
		"list":                      exitFailed, // no engine here
		"stop web":                  exitFailed,
		"image import /nonexistent": exitFailed,
		"plan /nonexistent":         exitFailed,
	} {
		t.Run(args, func(t *testing.T) {
			if got := code(run(strings.Fields(args), &bytes.Buffer{})); got != want {
				t.Fatalf("exit code %d, want %d", got, want)
			}
		})
	}
}

func TestPlanWorksWithoutAnEngine(t *testing.T) {
	isolate(t)
	f := filepath.Join(t.TempDir(), "w.json")
	write := func(s string) {
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plan := func() (map[string]any, int) {
		var b bytes.Buffer
		err := run([]string{"plan", f, "--json"}, &b)
		var v map[string]any
		if e := json.Unmarshal(b.Bytes(), &v); e != nil {
			t.Fatalf("not one JSON value: %v: %s", e, b.String())
		}
		return v, code(err)
	}
	write(`{"apiVersion":"goreecloud.container/v1alpha1","name":"web","image":"localhost/a:v1"}`)
	if v, c := plan(); c != 0 || v["action"] != "unknown" {
		t.Fatalf("exit code %d, plan %v", c, v)
	}
	write(`{"apiVersion":"goreecloud.container/v1alpha1","name":"web","image":"localhost/a:v1","secrets":["x"]}`)
	if v, c := plan(); c != exitProblems || len(v["problems"].([]any)) != 1 || v["action"] != "none" {
		t.Fatalf("exit code %d, plan %v", c, v)
	}
}
