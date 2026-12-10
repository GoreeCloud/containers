package retention

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

const maxRegistryPayload = 2 * 1024 * 1024

// SignedRegistry binds exact private snapshot bytes to a host, revision
// and validity interval. The payload still requires strict schema parsing.
type SignedRegistry struct {
	Host       string
	Revision   uint64
	IssuedUnix int64
	ExpiryUnix int64
	Payload    []byte
	Signature  []byte
}

// RegistryTrust must come from an independently authenticated local policy,
// not from the received snapshot. ExpectedRevision is an exact externally
// retained revision, not a revision claimed by the sender.
type RegistryTrust struct {
	Host             string
	ExpectedRevision uint64
	PublicKey        ed25519.PublicKey
	PublicKeySHA256  [32]byte
	Now              time.Time
}

// registryMessage uses length-prefixed fields and a dedicated domain.
// This key and signature namespace must not be reused for release signing.
func registryMessage(s SignedRegistry) ([]byte, error) {
	if len(s.Host) == 0 || len(s.Host) > 128 || s.Revision == 0 ||
		s.IssuedUnix <= 0 || s.ExpiryUnix <= s.IssuedUnix ||
		s.ExpiryUnix-s.IssuedUnix > 3600 ||
		len(s.Payload) == 0 || len(s.Payload) > maxRegistryPayload {
		return nil, errors.New("invalid registry envelope")
	}
	m := []byte("goreecloud-container-registry-v1\x00")
	m = binary.BigEndian.AppendUint32(m, uint32(len(s.Host)))
	m = append(m, s.Host...)
	m = binary.BigEndian.AppendUint64(m, s.Revision)
	m = binary.BigEndian.AppendUint64(m, uint64(s.IssuedUnix))
	m = binary.BigEndian.AppendUint64(m, uint64(s.ExpiryUnix))
	m = binary.BigEndian.AppendUint32(m, uint32(len(s.Payload)))
	m = append(m, s.Payload...)
	return m, nil
}

// VerifyRegistrySignature verifies cryptographic envelope evidence only.
// It does not attest registry contents, ownership, revocation state,
// clock trust, or deletion authority. Key enrollment, revision persistence,
// strict payload validation and protection integration remain upstream.
func VerifyRegistrySignature(s SignedRegistry, trust RegistryTrust) error {
	m, err := registryMessage(s)
	if err != nil {
		return err
	}
	if trust.Host != s.Host || trust.ExpectedRevision != s.Revision ||
		trust.Now.IsZero() || trust.Now.Unix() < s.IssuedUnix || trust.Now.Unix() >= s.ExpiryUnix ||
		len(trust.PublicKey) != ed25519.PublicKeySize ||
		sha256.Sum256(trust.PublicKey) != trust.PublicKeySHA256 ||
		len(s.Signature) != ed25519.SignatureSize {
		return errors.New("registry trust or freshness check failed")
	}
	if !ed25519.Verify(trust.PublicKey, m, s.Signature) {
		return errors.New("registry signature verification failed")
	}
	return nil
}
