// Package workload reads and checks the description of one container.
//
// Reading never fails on a merely unsupported setting. It is reported as a
// problem instead, so that a plan can name everything that would stop a run.
package workload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	APIVersion   = "goreecloud.container/v1alpha1"
	MaxFileBytes = 1 << 20

	DefaultMemory = 512 << 20
	DefaultPids   = 512
	minMemory     = 6 << 20 // runc needs about this much to start anything
	maxItems      = 256
	maxVolumes    = 32
	maxPorts      = 64
	maxPath       = 4096
	maxString     = 32 << 10

	// When a container starts again by itself. Without a value it never does.
	RestartOnFailure = "on-failure"
	RestartAlways    = "always"
)

// Workload is one container with every default filled in.
type Workload struct {
	APIVersion   string            `json:"apiVersion"`
	Name         string            `json:"name"`
	Image        string            `json:"image"`
	Command      []string          `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	WorkingDir   string            `json:"workingDir,omitempty"`
	User         string            `json:"user,omitempty"`
	MemoryBytes  int64             `json:"memoryBytes"`
	Pids         int64             `json:"pids"`
	MilliCPU     int64             `json:"milliCpu,omitempty"`
	WritableRoot bool              `json:"writableRoot"`
	Network      string            `json:"network"`
	Internet     bool              `json:"internet,omitempty"`
	Volumes      []Volume          `json:"volumes,omitempty"`
	Ports        []Port            `json:"ports,omitempty"`
	Restart      string            `json:"restart,omitempty"`
}

// Networked reports whether the container joins a private network.
func (w Workload) Networked() bool { return w.Network != "" && w.Network != "none" }

// Port makes one port of the container reachable at an address of this
// computer.
type Port struct {
	// Protocol is empty for TCP, as it was before there was a choice.
	Protocol  string `json:"protocol,omitempty"`
	Address   string `json:"address"`
	Host      uint16 `json:"host"`
	Container uint16 `json:"container"`
}

func (p Port) String() string {
	return fmt.Sprintf("%s to port %d", p.outside(), p.Container)
}

// UDP reports whether it is for UDP and not for TCP.
func (p Port) UDP() bool { return p.Protocol == "udp" }

func (p Port) outside() string {
	s := net.JoinHostPort(p.Address, strconv.Itoa(int(p.Host)))
	if p.UDP() {
		s += "/udp"
	}
	return s
}

// Local reports whether only this computer can use it.
func (p Port) Local() bool {
	a, err := netip.ParseAddr(p.Address)
	return err == nil && a.IsLoopback()
}

// Volume is a named place for files that outlive the container.
type Volume struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"readOnly,omitempty"`
}

// Problem is one reason a workload cannot run as written.
type Problem struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

type file struct {
	APIVersion   *string           `json:"apiVersion"`
	Name         *string           `json:"name"`
	Image        *string           `json:"image"`
	Command      []string          `json:"command"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	WorkingDir   string            `json:"workingDir"`
	User         string            `json:"user"`
	Memory       *string           `json:"memory"`
	Pids         *int64            `json:"pids"`
	CPUs         *float64          `json:"cpus"`
	WritableRoot bool              `json:"writableRoot"`
	Network      *string           `json:"network"`
	Internet     bool              `json:"internet"`
	Volumes      []json.RawMessage `json:"volumes"`
	Ports        []json.RawMessage `json:"ports"`
	Restart      *string           `json:"restart"`
}

var known = []string{"apiVersion", "name", "image", "command", "args", "env", "workingDir", "user", "memory", "pids", "cpus", "writableRoot", "network", "internet", "volumes", "ports", "restart"}

// Settings people will reasonably expect from other tools.
var later = map[string]string{
	"secrets":     "secrets are not available yet; do not put them in env, where anyone who can inspect the container can read them",
	"healthcheck": "health checks are not available yet",
	"build":       "building images is not available yet; import a finished image",
	"privileged":  "privileged containers are not supported",
	"services":    "this version runs one container per file",
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	envRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	userRE   = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)
	memoryRE = regexp.MustCompile(`^([0-9]{1,15})(B|KiB|MiB|GiB)$`)
	imageRE  = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._:/-]*(@sha256:[a-f0-9]{64})?$`)
)

// ValidName reports whether s can name a container.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidImage reports whether s can name an image.
func ValidImage(s string) bool {
	return len(s) <= 255 && imageRE.MatchString(s) && !strings.Contains(s, "//") && !strings.Contains(s, "..")
}

// Read decodes one description. An error means the file could not be
// understood at all; problems mean it was understood but cannot run.
func Read(r io.Reader) (Workload, []Problem, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
	if err != nil {
		return Workload{}, nil, err
	}
	if len(b) > MaxFileBytes {
		return Workload{}, nil, errors.New("file is larger than 1 MiB")
	}
	if !utf8.Valid(b) {
		return Workload{}, nil, errors.New("file is not valid UTF-8")
	}
	fields, err := topLevel(b)
	if err != nil {
		return Workload{}, nil, err
	}
	var problems []Problem
	for _, f := range fields {
		if slices.Contains(known, f) {
			continue
		}
		reason, ok := later[f]
		if !ok {
			reason = "unknown setting"
		}
		problems = append(problems, Problem{f, reason})
	}
	var in file
	if err := json.Unmarshal(b, &in); err != nil {
		return Workload{}, nil, friendly(err)
	}
	w, more := normalize(in)
	return w, append(problems, more...), nil
}

// topLevel returns the names in the outer object, refusing repeated names at
// any depth. encoding/json would silently keep the last one, and matches names
// without regard to case.
func topLevel(b []byte) ([]string, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	} else if t != json.Delim('{') {
		return nil, errors.New("the file must contain one JSON object")
	}
	names, err := object(d, 1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("unexpected content after the JSON object")
	}
	return names, nil
}

func object(d *json.Decoder, depth int) ([]string, error) {
	seen := map[string]bool{}
	var names []string
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("not valid JSON: %w", err)
		}
		k := t.(string) // the decoder only yields strings here
		fold := k
		if depth == 1 {
			fold = strings.ToLower(k)
		}
		if seen[fold] {
			return nil, fmt.Errorf("%q is set more than once", k)
		}
		seen[fold] = true
		names = append(names, k)
		if err := value(d, depth); err != nil {
			return nil, err
		}
	}
	_, err := d.Token()
	return names, err
}

func value(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("nested too deeply")
	}
	t, err := d.Token()
	if err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	switch t {
	case json.Delim('{'):
		_, err = object(d, depth+1)
		return err
	case json.Delim('['):
		for d.More() {
			if err := value(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return nil
}

func friendly(err error) error {
	var t *json.UnmarshalTypeError
	if errors.As(err, &t) {
		return fmt.Errorf("%s: expected %s, found %s", t.Field, t.Type, t.Value)
	}
	return fmt.Errorf("not valid JSON: %w", err)
}

func normalize(in file) (Workload, []Problem) {
	var p []Problem
	bad := func(field, format string, a ...any) { p = append(p, Problem{field, fmt.Sprintf(format, a...)}) }
	w := Workload{
		APIVersion: APIVersion, Command: in.Command, Args: in.Args, Env: in.Env,
		WorkingDir: in.WorkingDir, User: in.User, WritableRoot: in.WritableRoot,
		MemoryBytes: DefaultMemory, Pids: DefaultPids, Network: "none", Internet: in.Internet,
	}
	switch {
	case in.APIVersion == nil:
		bad("apiVersion", "missing; use %q", APIVersion)
	case *in.APIVersion != APIVersion:
		bad("apiVersion", "%q is not supported; use %q", *in.APIVersion, APIVersion)
	}
	if in.Name == nil {
		bad("name", "missing")
	} else if w.Name = *in.Name; !nameRE.MatchString(w.Name) {
		bad("name", "use 1 to 63 lowercase letters, digits or hyphens, not starting or ending with a hyphen")
	}
	if in.Image == nil {
		bad("image", "missing")
	} else if w.Image = *in.Image; !ValidImage(w.Image) {
		bad("image", "not a usable image name")
	}
	if in.Network != nil {
		switch w.Network = *in.Network; {
		case slices.Contains([]string{"host", "bridge", "default", "container"}, w.Network):
			bad("network", "%q has no meaning here; use \"none\" or a name of your own for a private network", w.Network)
		case !nameRE.MatchString(w.Network):
			bad("network", "use \"none\", or a name of 1 to 63 lowercase letters, digits or hyphens for a private network")
		}
	}
	if in.Restart != nil {
		switch *in.Restart {
		case "no":
		case RestartOnFailure, RestartAlways:
			w.Restart = *in.Restart
		case "unless-stopped":
			bad("restart", "use \"always\"; a container that you stop stays stopped")
		default:
			bad("restart", "use \"no\", \"on-failure\" or \"always\"")
		}
	}
	if w.Ports = ports(in.Ports, bad); len(in.Ports) > 0 && w.Network == "none" {
		bad("ports", "need a network; add for example \"network\": \"private\"")
	}
	for field, list := range map[string][]string{"command": in.Command, "args": in.Args} {
		if len(list) > maxItems {
			bad(field, "has more than %d items", maxItems)
		}
		for _, s := range list {
			if len(s) > maxString || strings.ContainsRune(s, 0) {
				bad(field, "contains an item that is too long or contains a zero byte")
				break
			}
		}
	}
	if len(in.Command) > 0 && in.Command[0] == "" {
		bad("command", "the first item is empty")
	}
	if len(in.Env) > maxItems {
		bad("env", "has more than %d entries", maxItems)
	}
	for k, v := range in.Env {
		if !envRE.MatchString(k) || len(v) > maxString || strings.ContainsRune(v, 0) {
			bad("env", "%q is not a usable variable", k)
		}
	}
	if in.WorkingDir != "" && (!path.IsAbs(in.WorkingDir) || path.Clean(in.WorkingDir) != in.WorkingDir || strings.ContainsRune(in.WorkingDir, 0)) {
		bad("workingDir", "must be a full path such as /app")
	}
	if in.User != "" {
		if _, _, err := ParseUser(in.User); err != nil {
			bad("user", "%v", err)
		}
	}
	if in.Memory != nil {
		if n, err := parseMemory(*in.Memory); err != nil {
			bad("memory", "%v", err)
		} else {
			w.MemoryBytes = n
		}
	}
	if in.Pids != nil {
		if w.Pids = *in.Pids; w.Pids < 1 || w.Pids > 1<<15 {
			bad("pids", "must be between 1 and 32768")
		}
	}
	if in.CPUs != nil {
		if c := *in.CPUs; !(c >= 0.01 && c <= 512) {
			bad("cpus", "must be between 0.01 and 512")
		} else {
			w.MilliCPU = int64(math.Round(c * 1000))
		}
	}
	w.Volumes = volumes(in.Volumes, bad)
	sort.Slice(p, func(i, j int) bool {
		if p[i].Field != p[j].Field {
			return p[i].Field < p[j].Field
		}
		return p[i].Reason < p[j].Reason
	})
	return w, p
}

// taken are places that every container already fills in itself.
var taken = []string{"/", "/tmp", "/run", "/dev", "/proc", "/sys"}

func volumes(raw []json.RawMessage, bad func(field, format string, a ...any)) []Volume {
	if len(raw) > maxVolumes {
		bad("volumes", "has more than %d entries", maxVolumes)
		return nil
	}
	var out []Volume
	for i, r := range raw {
		field := fmt.Sprintf("volumes[%d]", i)
		var parts map[string]json.RawMessage
		if err := json.Unmarshal(r, &parts); err != nil || parts == nil {
			bad(field, `use an object such as {"name": "data", "path": "/data"}`)
			continue
		}
		for k := range parts {
			switch k {
			case "name", "path", "readOnly":
			case "source", "hostPath", "bind":
				bad(field+"."+k, "folders of this computer cannot be shared with a container; use a named volume")
			default:
				bad(field+"."+k, "unknown setting")
			}
		}
		var v Volume
		if err := json.Unmarshal(r, &v); err != nil {
			bad(field, "%v", friendly(err))
			continue
		}
		if !nameRE.MatchString(v.Name) {
			bad(field+".name", "use 1 to 63 lowercase letters, digits or hyphens, not starting or ending with a hyphen")
		}
		if !path.IsAbs(v.Path) || path.Clean(v.Path) != v.Path || strings.ContainsRune(v.Path, 0) || len(v.Path) > maxPath {
			bad(field+".path", "must be a full path such as /data")
		} else if slices.Contains(taken, v.Path) || within(v.Path, "/proc") || within(v.Path, "/sys") || within(v.Path, "/dev") {
			bad(field+".path", "%s is needed by the container itself", v.Path)
		}
		for _, o := range out {
			if o.Name == v.Name {
				bad(field+".name", "%s is used twice", v.Name)
			}
			if o.Path == v.Path || within(o.Path, v.Path) || within(v.Path, o.Path) {
				bad(field+".path", "%s and %s overlap", o.Path, v.Path)
			}
		}
		out = append(out, v)
	}
	return out
}

func ports(raw []json.RawMessage, bad func(field, format string, a ...any)) []Port {
	if len(raw) > maxPorts {
		bad("ports", "has more than %d entries", maxPorts)
		return nil
	}
	var out []Port
	for i, r := range raw {
		field := fmt.Sprintf("ports[%d]", i)
		var parts map[string]json.RawMessage
		if err := json.Unmarshal(r, &parts); err != nil || parts == nil {
			bad(field, `use an object such as {"host": 8080, "container": 80}`)
			continue
		}
		for k := range parts {
			switch k {
			case "address", "host", "container", "protocol":
			default:
				bad(field+"."+k, "unknown setting")
			}
		}
		p := Port{Address: "127.0.0.1"}
		if err := json.Unmarshal(r, &p); err != nil {
			bad(field, "%v", friendly(err))
			continue
		}
		switch p.Protocol {
		case "tcp":
			p.Protocol = ""
		case "udp":
		default:
			if _, given := parts["protocol"]; given {
				bad(field+".protocol", `must be "tcp" or "udp"`)
			}
		}
		if p.Host == 0 {
			bad(field+".host", "must be a port from 1 to 65535 on this computer")
		}
		if p.Container == 0 {
			bad(field+".container", "must be a port from 1 to 65535 in the container")
		}
		if a, err := netip.ParseAddr(p.Address); err != nil || a.Zone() != "" || a.Is4In6() || a.String() != p.Address {
			bad(field+".address", "must be an address of this computer, such as 127.0.0.1")
		}
		for _, o := range out {
			if o.Host == p.Host && o.Address == p.Address && o.Protocol == p.Protocol {
				bad(field+".host", "%s is used twice", p.outside())
			}
		}
		out = append(out, p)
	}
	return out
}

func within(p, dir string) bool { return strings.HasPrefix(p, dir+"/") }

func parseMemory(s string) (int64, error) {
	m := memoryRE.FindStringSubmatch(s)
	if m == nil {
		return 0, errors.New(`use a whole number with B, KiB, MiB or GiB, such as "256MiB"`)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	shift := map[string]uint{"B": 0, "KiB": 10, "MiB": 20, "GiB": 30}[m[2]]
	if err != nil || n > math.MaxInt64>>shift {
		return 0, errors.New("too large")
	}
	if n <<= shift; n < minMemory {
		return 0, errors.New("must be at least 6MiB")
	}
	return n, nil
}

// ParseUser accepts numeric users only. Names live in files inside the image,
// and guessing at them could run a process as the wrong user.
func ParseUser(s string) (uid, gid uint32, err error) {
	if !userRE.MatchString(s) {
		return 0, 0, errors.New(`use a number such as "1000" or "1000:1000"; user names are not looked up yet`)
	}
	u, g, both := strings.Cut(s, ":")
	a, _ := strconv.ParseUint(u, 10, 32)
	b := uint64(0)
	if both {
		b, _ = strconv.ParseUint(g, 10, 32)
	}
	if a > 65535 || b > 65535 {
		return 0, 0, errors.New("must be 65535 or lower")
	}
	return uint32(a), uint32(b), nil
}

// Digest identifies the settings together with the exact image content. Two
// equal digests describe the same container. It is not a signature.
func (w Workload) Digest(imageDigest string) string {
	b, err := json.Marshal(struct {
		Workload Workload `json:"workload"`
		Image    string   `json:"imageDigest"`
	}{w, imageDigest})
	if err != nil {
		panic(err) // plain strings and numbers always encode
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
