package retention

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"
)

func TestRegistrySignature(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	s := SignedRegistry{Host: "fixture-host", Revision: 2, IssuedUnix: now.Unix() - 10,
		ExpiryUnix: now.Unix() + 60, Payload: []byte("synthetic fixture")}
	m, err := registryMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Signature = ed25519.Sign(private, m)
	trust := RegistryTrust{Host: s.Host, ExpectedRevision: 2, PublicKey: pub,
		PublicKeySHA256: sha256.Sum256(pub), Now: now}
	if err := VerifyRegistrySignature(s, trust); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*SignedRegistry, *RegistryTrust)
	}{
		{"tamper", func(s *SignedRegistry, _ *RegistryTrust) { s.Payload = []byte("changed") }},
		{"host", func(s *SignedRegistry, t *RegistryTrust) { t.Host = "other" }},
		{"revision", func(s *SignedRegistry, t *RegistryTrust) { t.ExpectedRevision = 3 }},
		{"expired", func(s *SignedRegistry, t *RegistryTrust) { t.Now = time.Unix(s.ExpiryUnix, 0) }},
		{"future", func(s *SignedRegistry, t *RegistryTrust) { t.Now = time.Unix(s.IssuedUnix-1, 0) }},
		{"pin", func(s *SignedRegistry, t *RegistryTrust) { t.PublicKeySHA256 = [32]byte{} }},
		{"signature", func(s *SignedRegistry, _ *RegistryTrust) { s.Signature = nil }},
		{"interval", func(s *SignedRegistry, _ *RegistryTrust) { s.ExpiryUnix = s.IssuedUnix + 3601 }},
		{"empty", func(s *SignedRegistry, _ *RegistryTrust) { s.Payload = nil }},
		{"oversize", func(s *SignedRegistry, _ *RegistryTrust) { s.Payload = make([]byte, maxRegistryPayload+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, y := s, trust
			tc.change(&x, &y)
			if VerifyRegistrySignature(x, y) == nil {
				t.Fatal("invalid signature evidence accepted")
			}
		})
	}
}
