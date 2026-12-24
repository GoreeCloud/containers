package workload

import (
	"strings"
	"testing"
)

const minimal = `{"apiVersion":"goreecloud.container/v1alpha1","name":"web","image":"localhost/app:v1"`

func TestDefaultsAreFilledIn(t *testing.T) {
	w, p, err := Read(strings.NewReader(minimal + `}`))
	if err != nil || len(p) != 0 {
		t.Fatalf("%v %v", p, err)
	}
	if w.MemoryBytes != DefaultMemory || w.Pids != DefaultPids || w.Network != "none" || w.WritableRoot {
		t.Fatalf("unexpected defaults: %+v", w)
	}
}

func TestEveryProblemIsNamedAtOnce(t *testing.T) {
	_, p, err := Read(strings.NewReader(`{"apiVersion":"v9","name":"Web!","ports":[80],"colour":"red","network":"host",
		"memory":"1MiB","pids":0,"cpus":0,"user":"nginx","workingDir":"app","env":{"A-B":"x"},"command":[""]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range p {
		got[x.Field] = x.Reason
	}
	for _, f := range []string{"apiVersion", "name", "image", "ports", "colour", "network", "memory", "pids", "cpus", "user", "workingDir", "env", "command"} {
		if got[f] == "" {
			t.Errorf("no problem reported for %s", f)
		}
	}
	if !strings.Contains(got["ports"], "not available yet") || got["colour"] != "unknown setting" {
		t.Errorf("unhelpful reasons: %v", got)
	}
}

func TestUnreadable(t *testing.T) {
	for name, s := range map[string]string{
		"empty":           ``,
		"not an object":   `[]`,
		"truncated":       minimal,
		"trailing":        minimal + `} {}`,
		"repeated":        minimal + `,"name":"other"}`,
		"repeated case":   minimal + `,"NAME":"other"}`,
		"repeated nested": minimal + `,"env":{"A":"1","A":"2"}}`,
		"wrong type":      minimal + `,"pids":"many"}`,
		"fraction":        minimal + `,"pids":1.5}`,
		"invalid utf-8":   minimal + `,"args":["` + "\xff" + `"]}`,
		"deep":            minimal + `,"x":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`,
		"large":           minimal + `,"x":"` + strings.Repeat("a", MaxFileBytes) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Read(strings.NewReader(s)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Names differing only in case are different variables, not repeats.
	if _, p, err := Read(strings.NewReader(minimal + `,"env":{"a":"1","A":"2"}}`)); err != nil || len(p) != 0 {
		t.Fatalf("%v %v", p, err)
	}
}

// encoding/json matches "MEMORY" to memory. Accepting the value while also
// calling the name unknown would be confusing, so it must be a problem.
func TestNamesAreCaseSensitive(t *testing.T) {
	_, p, err := Read(strings.NewReader(minimal + `,"Memory":"64MiB"}`))
	if err != nil || len(p) != 1 || p[0].Field != "Memory" {
		t.Fatalf("%v %v", p, err)
	}
}

func TestMemory(t *testing.T) {
	for s, want := range map[string]int64{"6MiB": 6 << 20, "1GiB": 1 << 30, "6291456B": 6 << 20, "5MiB": 0, "64MB": 0, "64": 0, "-1MiB": 0, "1.5GiB": 0, "999999999999999GiB": 0} {
		n, err := parseMemory(s)
		if n != want || (err == nil) != (want != 0) {
			t.Errorf("%s: %d, %v", s, n, err)
		}
	}
}

func TestUser(t *testing.T) {
	if u, g, err := ParseUser("1000:50"); u != 1000 || g != 50 || err != nil {
		t.Fatal(u, g, err)
	}
	for _, s := range []string{"nginx", "1000:", ":0", "65536", "0:70000", "-1", "1:1:1", " 1"} {
		if _, _, err := ParseUser(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestDigest(t *testing.T) {
	a, _, _ := Read(strings.NewReader(minimal + `,"env":{"A":"1","B":"2"}}`))
	b, _, _ := Read(strings.NewReader(`{"env":{"B":"2","A":"1"},"memory":"512MiB",` + minimal[1:] + `}`))
	c, _, _ := Read(strings.NewReader(minimal + `,"env":{"A":"1","B":"3"}}`))
	if a.Digest("x") != b.Digest("x") {
		t.Error("the same settings gave different digests")
	}
	if a.Digest("x") == c.Digest("x") || a.Digest("x") == a.Digest("y") {
		t.Error("different settings or images gave the same digest")
	}
}

func FuzzRead(f *testing.F) {
	f.Add(minimal + `}`)
	f.Add(`{"env":{"a":null},"cpus":1e999}`)
	f.Fuzz(func(t *testing.T, s string) {
		w, p, err := Read(strings.NewReader(s))
		if err != nil || len(p) != 0 {
			return
		}
		if !ValidName(w.Name) || w.Image == "" || w.Network != "none" || w.MemoryBytes < minMemory || w.Pids < 1 {
			t.Fatalf("accepted without a problem: %+v", w)
		}
	})
}
