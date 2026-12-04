package stack

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

const NetworkPolicyKind = "ServiceNetworkPolicy"

type NetworkRule struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}
type networkDeclaration struct {
	APIVersion  string        `json:"apiVersion"`
	Kind        string        `json:"kind"`
	StackSHA256 string        `json:"stackSHA256"`
	Rules       []NetworkRule `json:"rules"`
}
type NetworkReview struct {
	ReadOnly                  bool          `json:"readOnly"`
	StackSHA256               string        `json:"stackSHA256"`
	PolicySHA256              string        `json:"policySHA256"`
	ProposedDefaultDeny       bool          `json:"proposedDefaultDeny"`
	Rules                     []NetworkRule `json:"rules"`
	ProposedReplicaPortPairs  int           `json:"proposedReplicaPortPairs"`
	NetworkEnforced           bool          `json:"networkEnforced"`
	ExternalAccessAuthorized  bool          `json:"externalAccessAuthorized"`
	MIPSAuthorizationVerified bool          `json:"mipsAuthorizationVerified"`
	DeploymentAuthorized      bool          `json:"deploymentAuthorized"`
}

// ReviewNetwork validates an independently pinned, explicit directed TCP
// allowlist. Stack dependencies never imply network permission. This proposal
// cannot change the stack's isolated execution profile.
func ReviewNetwork(s Spec, raw []byte, pin string) (NetworkReview, error) {
	var empty NetworkReview
	if len(raw) == 0 || len(raw) > 64<<10 || !imagePattern.MatchString(pin) || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != pin {
		return empty, errors.New("network policy content pin mismatch or size invalid")
	}
	if e := Validate(s); e != nil {
		return empty, e
	}
	if e := rejectDuplicate(raw); e != nil {
		return empty, errors.New("ambiguous network policy")
	}
	var d networkDeclaration
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&d); e != nil {
		return empty, errors.New("unsupported network policy")
	}
	if e := decoder.Decode(new(any)); e != io.EOF {
		return empty, errors.New("trailing network policy content")
	}
	fingerprint, e := canonicalFingerprint(s)
	if e != nil {
		return empty, e
	}
	if d.APIVersion != APIVersion || d.Kind != NetworkPolicyKind || d.StackSHA256 != fingerprint || d.Rules == nil || len(d.Rules) > 64 {
		return empty, errors.New("invalid version, stack pin or rule bound")
	}
	known := map[string]int{}
	for _, svc := range s.Services {
		known[svc.Name] = svc.Replicas
	}
	seen := map[NetworkRule]bool{}
	pairs := 0
	for _, r := range d.Rules {
		if !namePattern.MatchString(r.From) || !namePattern.MatchString(r.To) || known[r.From] == 0 || known[r.To] == 0 || r.From == r.To || r.Protocol != "tcp" || r.Port < 1024 || r.Port > 65535 || seen[r] {
			return empty, errors.New("invalid or duplicate directed internal TCP rule")
		}
		seen[r] = true
		pairs += known[r.From] * known[r.To]
		if pairs > 4096 {
			return empty, errors.New("network replica-port pair budget exceeded")
		}
	}
	rules := append([]NetworkRule{}, d.Rules...)
	sort.Slice(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Port < b.Port
	})
	return NetworkReview{ReadOnly: true, StackSHA256: fingerprint, PolicySHA256: pin, ProposedDefaultDeny: true, Rules: rules, ProposedReplicaPortPairs: pairs}, nil
}
func LoadNetworkReview(s Spec, name, pin string) (NetworkReview, error) {
	var empty NetworkReview
	absolute, e := filepath.Abs(name)
	if e != nil {
		return empty, e
	}
	parent := filepath.Dir(absolute)
	resolved, e := filepath.EvalSymlinks(parent)
	if e != nil || resolved != parent {
		return empty, errors.New("unsafe network policy parent")
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return empty, e
	}
	defer root.Close()
	base := filepath.Base(absolute)
	before, e := root.Lstat(base)
	if e != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 64<<10 {
		return empty, errors.New("invalid network policy file")
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || (before.Mode().Perm() != 0600 && before.Mode().Perm() != 0400) || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return empty, errors.New("private network policy required")
	}
	f, e := regularinput.Open(root, base, before)
	if e != nil {
		return empty, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if e != nil || int64(len(raw)) != before.Size() {
		return empty, errors.New("network policy changed during read")
	}
	if e = verifyStackInputIdentity(root, f, before, base); e != nil {
		return empty, e
	}
	return ReviewNetwork(s, raw, pin)
}
