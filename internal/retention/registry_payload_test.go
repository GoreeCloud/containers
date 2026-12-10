package retention

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

func TestVerifiedAssignments(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	trust := RegistryTrust{Host: "host-a", ExpectedRevision: 2, PublicKey: pub,
		PublicKeySHA256: sha256.Sum256(pub), Now: now}
	const row = `{"engine":"docker","store":"local","kind":"image","id":"sha256:abc","component":"app/api","role":"testing"}`
	const good = `{"schemaVersion":1,"host":"host-a","assignments":[` + row + `]}`
	check := func(payload string, wrongPin bool) ([]Assignment, error) {
		s := SignedRegistry{Host: trust.Host, Revision: 2, IssuedUnix: now.Unix() - 1,
			ExpiryUnix: now.Unix() + 60, Payload: []byte(payload)}
		m, err := registryMessage(s)
		if err != nil {
			return nil, err
		}
		s.Signature = ed25519.Sign(private, m)
		pin := sha256.Sum256(s.Payload)
		if wrongPin {
			pin = [32]byte{}
		}
		return VerifiedAssignments(s, trust, pin)
	}
	a, err := check(good, false)
	if err != nil || len(a) != 1 || a[0].Role != "testing" || a[0].Component != "app/api" {
		t.Fatalf("valid registry refused: %+v %v", a, err)
	}
	for _, tc := range []struct {
		name, payload string
		pin           bool
	}{
		{"wrong digest", good, true},
		{"wrong payload host", strings.Replace(good, "host-a", "host-b", 1), false},
		{"duplicate key", strings.Replace(good, `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`, 1), false},
		{"unknown field", strings.Replace(good, `"role":`, `"extra":0,"role":`, 1), false},
		{"case variant", strings.Replace(good, `"engine":`, `"Engine":`, 1), false},
		{"invalid role", strings.Replace(good, "testing", "orphaned", 1), false},
		{"invalid component", strings.Replace(good, "app/api", "../api", 1), false},
		{"duplicate object", `{"schemaVersion":1,"host":"host-a","assignments":[` + row + "," + row + `]}`, false},
		{"store alias", `{"schemaVersion":1,"host":"host-a","assignments":[` + row + "," + strings.Replace(row, "docker", "podman", 1) + `]}`, false},
		{"null assignments", `{"schemaVersion":1,"host":"host-a","assignments":null}`, false},
		{"trailing data", good + " {}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := check(tc.payload, tc.pin); err == nil {
				t.Fatal("malformed signed registry accepted")
			}
		})
	}
}

func TestPlanSignedReview(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	s := SignedRegistry{Host: "host-a", Revision: 1, IssuedUnix: now.Unix() - 1,
		ExpiryUnix: now.Unix() + 60,
		Payload:    []byte(`{"schemaVersion":1,"host":"host-a","assignments":[{"engine":"docker","store":"local","kind":"image","id":"sha256:abc","component":"app/api","role":"testing"}]}`)}
	m, err := registryMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Signature = ed25519.Sign(private, m)
	trust := RegistryTrust{Host: s.Host, ExpectedRevision: 1, PublicKey: pub,
		PublicKeySHA256: sha256.Sum256(pub), Now: now}
	o := Object{"docker", "local", "image", "sha256:abc"}
	observed := []Observation{{o, ""}}
	r, err := PlanSignedReview(s, trust, sha256.Sum256(s.Payload), true, observed, nil)
	if err != nil || r.Protected != 1 || r.ReviewEligible != 0 || r.DeletionAuthorized {
		t.Fatalf("signature alone bypassed protection: %+v %v", r, err)
	}
	if _, err = PlanSignedReview(s, trust, [32]byte{}, true, observed, nil); err == nil {
		t.Fatal("wrong payload pin accepted")
	}
}
