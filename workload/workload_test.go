package workload

import (
	"encoding/json"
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
	_, p, err := Read(strings.NewReader(`{"apiVersion":"v9","name":"Web!","secrets":["x"],"colour":"red","network":"host",
		"memory":"1MiB","pids":0,"cpus":0,"user":"nginx","workingDir":"app","env":{"A-B":"x"},"command":[""]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range p {
		got[x.Field] = x.Reason
	}
	for _, f := range []string{"apiVersion", "name", "image", "secrets", "colour", "network", "memory", "pids", "cpus", "user", "workingDir", "env", "command"} {
		if got[f] == "" {
			t.Errorf("no problem reported for %s", f)
		}
	}
	if !strings.Contains(got["secrets"], "not available yet") || got["colour"] != "unknown setting" {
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

func TestVolumes(t *testing.T) {
	read := func(volumes string) (Workload, string) {
		t.Helper()
		w, p, err := Read(strings.NewReader(`{"apiVersion":"` + APIVersion + `","name":"a","image":"b","volumes":` + volumes + `}`))
		if err != nil {
			t.Fatalf("%s: %v", volumes, err)
		}
		var out []string
		for _, x := range p {
			out = append(out, x.Field+": "+x.Reason)
		}
		return w, strings.Join(out, "\n")
	}
	w, p := read(`[{"name":"data","path":"/data"},{"name":"conf","path":"/etc/app","readOnly":true}]`)
	if p != "" || len(w.Volumes) != 2 || w.Volumes[0] != (Volume{"data", "/data", false}) || w.Volumes[1] != (Volume{"conf", "/etc/app", true}) {
		t.Fatalf("%+v %s", w.Volumes, p)
	}
	for volumes, want := range map[string]string{
		`["data:/data"]`:                                        `volumes[0]: use an object`,
		`[null]`:                                                `volumes[0]: use an object`,
		`[{"name":"data"}]`:                                     `volumes[0].path: must be a full path`,
		`[{"path":"/data"}]`:                                    `volumes[0].name: use 1 to 63`,
		`[{"name":"../x","path":"/data"}]`:                      `volumes[0].name: use 1 to 63`,
		`[{"name":"a","path":"data"}]`:                          `volumes[0].path: must be a full path`,
		`[{"name":"a","path":"/data/../etc"}]`:                  `volumes[0].path: must be a full path`,
		`[{"name":"a","path":"/"}]`:                             `volumes[0].path: / is needed`,
		`[{"name":"a","path":"/proc/sys"}]`:                     `volumes[0].path: /proc/sys is needed`,
		`[{"name":"a","path":"/tmp"}]`:                          `volumes[0].path: /tmp is needed`,
		`[{"name":"a","path":"/a","source":"/home"}]`:           `volumes[0].source: folders of this computer`,
		`[{"name":"a","path":"/a","size":"1GiB"}]`:              `volumes[0].size: unknown setting`,
		`[{"name":"a","path":"/a","readonly":true}]`:            `volumes[0].readonly: unknown setting`,
		`[{"name":"a","path":"/a","readOnly":"yes"}]`:           `volumes[0]: readOnly: expected bool`,
		`[{"name":"a","path":"/a"},{"name":"a","path":"/b"}]`:   `volumes[1].name: a is used twice`,
		`[{"name":"a","path":"/a"},{"name":"b","path":"/a"}]`:   `volumes[1].path: /a and /a overlap`,
		`[{"name":"a","path":"/a"},{"name":"b","path":"/a/b"}]`: `volumes[1].path: /a and /a/b overlap`,
	} {
		if _, got := read(volumes); !strings.Contains(got, want) {
			t.Errorf("%s:\n got  %s\n want %s", volumes, got, want)
		}
	}
	if _, p := read(`[{"name":"a","path":"/ab"},{"name":"b","path":"/a"}]`); p != "" {
		t.Errorf("neighbours are not nested: %s", p)
	}
	// Containers made before volumes existed must keep their digest.
	if plain, _ := read(`[]`); plain.Digest("x") != (Workload{APIVersion: APIVersion, Name: "a", Image: "b", MemoryBytes: DefaultMemory, Pids: DefaultPids, Network: "none"}).Digest("x") {
		t.Error("an empty list changes the digest")
	}
	if a, b := w.Digest("x"), (Workload{}).Digest("x"); a == b {
		t.Error("volumes do not count")
	}
}

func TestProtocols(t *testing.T) {
	read := func(ports string) Workload {
		t.Helper()
		w, p, err := Read(strings.NewReader(minimal + `,"network":"web","ports":` + ports + `}`))
		if err != nil || len(p) != 0 {
			t.Fatal(p, err)
		}
		return w
	}
	w := read(`[{"host":53,"container":5353,"protocol":"udp"},{"host":53,"container":5353,"protocol":"tcp"}]`)
	if !w.Ports[0].UDP() || w.Ports[1].UDP() {
		t.Fatalf("%+v", w.Ports)
	}
	if a, b := w.Ports[0].String(), w.Ports[1].String(); a != "127.0.0.1:53/udp to port 5353" || b != "127.0.0.1:53 to port 5353" {
		t.Fatal(a, b)
	}
	// Saying what was always meant does not make it another container.
	plain, said := read(`[{"host":80,"container":80}]`), read(`[{"host":80,"container":80,"protocol":"tcp"}]`)
	if plain.Digest("x") != said.Digest("x") {
		t.Error("naming TCP changes the container")
	}
	if b, _ := json.Marshal(plain.Ports); string(b) != `[{"address":"127.0.0.1","host":80,"container":80}]` {
		t.Errorf("containers made earlier would count as changed: %s", b)
	}
	_, p, _ := Read(strings.NewReader(minimal + `,"network":"web","ports":[{"host":53,"container":1,"protocol":"udp"},{"host":53,"container":2,"protocol":"udp"}]}`))
	if len(p) != 1 || !strings.Contains(p[0].Reason, "127.0.0.1:53/udp is used twice") {
		t.Error(p)
	}
}

func TestNetworksAndPorts(t *testing.T) {
	read := func(rest string) (Workload, string) {
		t.Helper()
		w, p, err := Read(strings.NewReader(`{"apiVersion":"` + APIVersion + `","name":"a","image":"b",` + rest + `}`))
		if err != nil {
			t.Fatalf("%s: %v", rest, err)
		}
		var out []string
		for _, x := range p {
			out = append(out, x.Field+": "+x.Reason)
		}
		return w, strings.Join(out, "\n")
	}
	w, p := read(`"network":"web","ports":[{"host":8080,"container":80},{"address":"0.0.0.0","host":8443,"container":443},{"address":"::1","host":8080,"container":80}]`)
	if p != "" || w.Network != "web" || len(w.Ports) != 3 {
		t.Fatalf("%+v %s", w, p)
	}
	// Leaving the address out must never mean every address.
	if w.Ports[0].Address != "127.0.0.1" || !w.Ports[0].Local() || w.Ports[1].Local() || !w.Ports[2].Local() {
		t.Fatalf("%+v", w.Ports)
	}
	net := `"network":"web","ports":`
	for rest, want := range map[string]string{
		`"ports":[{"host":8080,"container":80}]`:                            `ports: need a network`,
		`"network":"host"`:                                                  `network: "host" has no meaning here`,
		`"network":"My Net"`:                                                `network: use "none", or a name`,
		net + `["8080:80"]`:                                                 `ports[0]: use an object`,
		net + `[8080]`:                                                      `ports[0]: use an object`,
		net + `[{"host":8080}]`:                                             `ports[0].container: must be a port`,
		net + `[{"container":80}]`:                                          `ports[0].host: must be a port`,
		net + `[{"host":70000,"container":80}]`:                             `ports[0]: `,
		net + `[{"host":-1,"container":80}]`:                                `ports[0]: `,
		net + `[{"host":53,"container":53,"protocol":"sctp"}]`:              `ports[0].protocol: must be "tcp" or "udp"`,
		net + `[{"host":53,"container":53,"protocol":"UDP"}]`:               `ports[0].protocol: must be "tcp" or "udp"`,
		net + `[{"host":53,"container":53,"protocol":""}]`:                  `ports[0].protocol: must be "tcp" or "udp"`,
		net + `[{"host":53,"container":53,"protocol":17}]`:                  `ports[0]: `,
		net + `[{"host":80,"container":80,"address":""}]`:                   `ports[0].address: must be an address`,
		net + `[{"host":80,"container":80,"address":"localhost"}]`:          `ports[0].address: must be an address`,
		net + `[{"host":80,"container":80,"address":"::ffff:1.2.3.4"}]`:     `ports[0].address: must be an address`,
		net + `[{"host":80,"container":80,"address":"fe80::1%eth0"}]`:       `ports[0].address: must be an address`,
		net + `[{"host":80,"container":80,"ip":"0.0.0.0"}]`:                 `ports[0].ip: unknown setting`,
		net + `[{"host":8080,"container":80},{"host":8080,"container":81}]`: `ports[1].host: 127.0.0.1:8080 is used twice`,
	} {
		if _, got := read(rest); !strings.Contains(got, want) {
			t.Errorf("%s:\n got  %s\n want %s", rest, got, want)
		}
	}
}

func TestRestart(t *testing.T) {
	base := `{"apiVersion":"goreecloud.container/v1alpha1","name":"a","image":"b"`
	plain, _, err := Read(strings.NewReader(base + `}`))
	if err != nil {
		t.Fatal(err)
	}
	for set, want := range map[string]string{`"no"`: "", `"always"`: RestartAlways, `"on-failure"`: RestartOnFailure} {
		w, p, err := Read(strings.NewReader(base + `,"restart":` + set + `}`))
		if err != nil || len(p) > 0 || w.Restart != want {
			t.Errorf("%s: %q %v %v", set, w.Restart, p, err)
		}
		if same := w.Digest("x") == plain.Digest("x"); same != (want == "") {
			t.Errorf("%s: is it the same container? %v", set, same)
		}
	}
	for set, say := range map[string]string{`"unless-stopped"`: "stays stopped", `"Always"`: "use", `""`: "use"} {
		w, p, err := Read(strings.NewReader(base + `,"restart":` + set + `}`))
		if err != nil || len(p) != 1 || p[0].Field != "restart" || !strings.Contains(p[0].Reason, say) || w.Restart != "" {
			t.Errorf("%s: %q %v %v", set, w.Restart, p, err)
		}
	}
	if _, _, err := Read(strings.NewReader(base + `,"restart":true}`)); err == nil {
		t.Error("a yes or no was accepted")
	}
}

func TestInternet(t *testing.T) {
	base := `{"apiVersion":"goreecloud.container/v1alpha1","name":"a","image":"b"`
	plain, _, err := Read(strings.NewReader(base + `}`))
	if err != nil || plain.Internet {
		t.Fatal("not asked for:", plain.Internet, err)
	}
	for set, want := range map[string]bool{"true": true, "false": false} {
		w, p, err := Read(strings.NewReader(base + `,"internet":` + set + `}`))
		if err != nil || len(p) > 0 || w.Internet != want || (w.Digest("x") == plain.Digest("x")) == want {
			t.Errorf("%s: %v %v %v", set, w.Internet, p, err)
		}
	}
	if _, _, err := Read(strings.NewReader(base + `,"internet":"yes"}`)); err == nil {
		t.Error("a word was accepted")
	}
	if _, p, _ := Read(strings.NewReader(base + `,"internet":true,"ports":[{"host":80,"container":80}]}`)); len(p) != 1 {
		t.Error("ports without a network:", p)
	}
}
