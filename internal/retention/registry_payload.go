package retention

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"
)

var registryToken = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
var registryComponent = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// strictObject rejects duplicate, unknown and missing keys, including
// case variants. Nested records are validated separately against their schema.
func strictObject(raw []byte, fields ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return nil, errors.New("invalid registry object")
	}
	allowed := make(map[string]bool)
	for _, f := range fields {
		allowed[f] = true
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || out[key] != nil {
			return nil, errors.New("invalid registry field")
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return nil, errors.New("invalid registry value")
		}
		out[key] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(out) != len(fields) {
		return nil, errors.New("incomplete registry object")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing registry data")
	}
	return out, nil
}

func registryRole(kind, role string) bool {
	switch role {
	case "production", "development", "testing", "failed":
		return kind == "image" || kind == "container"
	case "rollback":
		return kind == "image"
	case "stopped-production", "orphaned":
		return kind == "container"
	default:
		return false
	}
}

// VerifiedAssignments verifies the signed envelope and an independently
// retained exact payload digest before parsing host-bound assignments.
// The caller must retain trust, digest, revision and clock outside the
// received snapshot. Successful parsing does not attest ownership truth.
func VerifiedAssignments(s SignedRegistry, trust RegistryTrust, expectedDigest [32]byte) ([]Assignment, error) {
	if len(s.Payload) > maxRegistryPayload {
		return nil, errors.New("registry payload too large")
	}
	// Use one private copy for signature, digest and schema verification.
	s.Payload = bytes.Clone(s.Payload)
	if err := VerifyRegistrySignature(s, trust); err != nil {
		return nil, err
	}
	if sha256.Sum256(s.Payload) != expectedDigest || !utf8.Valid(s.Payload) || !registryToken.MatchString(s.Host) {
		return nil, errors.New("registry payload pin or encoding mismatch")
	}
	doc, err := strictObject(s.Payload, "schemaVersion", "host", "assignments")
	if err != nil {
		return nil, err
	}
	var version int
	var host string
	var rows []json.RawMessage
	if json.Unmarshal(doc["schemaVersion"], &version) != nil || version != 1 ||
		json.Unmarshal(doc["host"], &host) != nil || host != s.Host ||
		json.Unmarshal(doc["assignments"], &rows) != nil || rows == nil || len(rows) > 10000 {
		return nil, errors.New("invalid registry schema or host")
	}
	out := make([]Assignment, 0, len(rows))
	seen := make(map[Object]bool)
	stores := make(map[string]string)
	for _, raw := range rows {
		record, err := strictObject(raw, "engine", "store", "kind", "id", "component", "role")
		if err != nil {
			return nil, err
		}
		values := make(map[string]string)
		for k, v := range record {
			var value string
			if json.Unmarshal(v, &value) != nil || value == "" {
				return nil, errors.New("invalid registry string")
			}
			values[k] = value
		}
		o := Object{values["engine"], values["store"], values["kind"], values["id"]}
		component, role := values["component"], values["role"]
		if !validObject(o) || !registryToken.MatchString(o.Store) || !registryToken.MatchString(o.ID) ||
			!registryComponent.MatchString(component) || !registryRole(o.Kind, role) || seen[o] {
			return nil, errors.New("invalid or duplicate registry assignment")
		}
		if engine, exists := stores[o.Store]; exists && engine != o.Engine {
			return nil, errors.New("registry store alias")
		}
		stores[o.Store], seen[o] = o.Engine, true
		out = append(out, Assignment{o, component, role})
	}
	return out, nil
}
