package retention

import (
	"errors"
	"time"
)

// ExpiryEvidence contains verified lifecycle observations from a trusted
// adapter. A zero or future timestamp never satisfies an expiry rule.
type ExpiryEvidence struct {
	Verified            bool
	LastActivity        time.Time
	CompletedAt         time.Time
	DiagnosticsRetained bool
}

// Expired uses the more conservative last-activity anchor for testing images.
// Failed objects need retained diagnostics and verified completion.
func Expired(kind, role string, e ExpiryEvidence, now time.Time) bool {
	if !e.Verified || now.IsZero() || (kind != "image" && kind != "container") {
		return false
	}
	valid := func(t time.Time) bool { return !t.IsZero() && !t.After(now) }
	if (!e.LastActivity.IsZero() && !valid(e.LastActivity)) ||
		(!e.CompletedAt.IsZero() && !valid(e.CompletedAt)) {
		return false
	}
	switch role {
	case "development":
		return valid(e.LastActivity) && now.Sub(e.LastActivity) >= 72*time.Hour
	case "testing":
		if kind == "image" {
			return valid(e.LastActivity) && now.Sub(e.LastActivity) >= 24*time.Hour
		}
		return valid(e.CompletedAt) && (e.LastActivity.IsZero() || !e.LastActivity.After(e.CompletedAt))
	case "failed":
		return e.DiagnosticsRetained && valid(e.CompletedAt) &&
			(e.LastActivity.IsZero() || !e.LastActivity.After(e.CompletedAt))
	default:
		return false
	}
}

// ReviewEvidence links a single observed object to protection and expiry
// evidence. Identity, authenticity and completeness must be established by
// the caller; this pure function does not attest live runtime state.
type ReviewEvidence struct {
	Object
	Protection ProtectionEvidence
	Expiry     ExpiryEvidence
}

type PlanReport struct {
	ReadOnly           bool
	DeletionAuthorized bool
	Discovery          DiscoveryReport
	ReviewEligible     int
	Protected          int
	BlockerCounts      map[string]int
}

// PlanReview combines quota findings, all observed image references and
// protection evidence. It produces aggregate counts, never object IDs or
// executable deletion instructions. No resource is removed by this function.
func PlanReview(complete bool, observed []Observation, assignments []Assignment, evidence []ReviewEvidence, now time.Time) (PlanReport, error) {
	if len(evidence) > 100000 || now.IsZero() {
		return PlanReport{}, errors.New("invalid review input")
	}
	d, err := Discover(complete, observed, assignments)
	if err != nil {
		return PlanReport{}, err
	}
	r := PlanReport{ReadOnly: true, Discovery: d, BlockerCounts: map[string]int{}}
	objects := make(map[Object]bool)
	refs := make(map[Object]bool)
	roles := make(map[Object]string)
	for _, o := range observed {
		objects[o.Object] = true
		if o.Kind == "container" && o.ImageID != "" {
			refs[Object{o.Engine, o.Store, "image", o.ImageID}] = true
		}
	}
	for _, a := range assignments {
		roles[a.Object] = a.Role
	}
	byObject := make(map[Object]ReviewEvidence)
	for _, e := range evidence {
		if !objects[e.Object] {
			return PlanReport{}, errors.New("review evidence for unobserved object")
		}
		if _, exists := byObject[e.Object]; exists {
			return PlanReport{}, errors.New("duplicate review evidence")
		}
		byObject[e.Object] = e
	}
	for _, o := range observed {
		e := byObject[o.Object]
		p := e.Protection
		// Derive identity, role, expiry and known references, rather than
		// accepting optimistic values in the caller's protection record.
		p.Kind, p.Role = o.Kind, roles[o.Object]
		p.InventoryVerified = p.InventoryVerified && d.Audit.InventoryComplete
		p.OwnershipVerified = p.OwnershipVerified && p.Role != ""
		p.Referenced = p.Referenced || refs[o.Object]
		p.Expired = Expired(p.Kind, p.Role, e.Expiry, now)
		result, err := Protect(p)
		if err != nil {
			return PlanReport{}, err
		}
		if result.ReviewEligible {
			r.ReviewEligible++
		} else {
			r.Protected++
			for _, reason := range result.Blockers {
				r.BlockerCounts[reason]++
			}
		}
	}
	return r, nil
}

// PlanSignedReview binds the review to the exact independently pinned
// signed registry snapshot. Runtime evidence remains a caller assertion.
func PlanSignedReview(s SignedRegistry, trust RegistryTrust, expectedDigest [32]byte, complete bool, observed []Observation, evidence []ReviewEvidence) (PlanReport, error) {
	assignments, err := VerifiedAssignments(s, trust, expectedDigest)
	if err != nil {
		return PlanReport{}, err
	}
	return PlanReview(complete, observed, assignments, evidence, trust.Now)
}
