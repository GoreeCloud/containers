package retention

import (
	"slices"
	"testing"
)

func TestProtectionReviewOnly(t *testing.T) {
	e := ProtectionEvidence{
		Kind: "image", Role: "testing", Expired: true,
		OwnershipVerified: true, InventoryVerified: true, DependenciesChecked: true,
		RecoveryVerified: true, DataSafetyVerified: true, LifecycleVerified: true,
	}
	r, err := Protect(e)
	if err != nil || !r.ReadOnly || !r.ReviewEligible || r.DeletionAuthorized {
		t.Fatalf("unexpected review result: %+v %v", r, err)
	}
}

func TestProtectionEachBlocker(t *testing.T) {
	base := ProtectionEvidence{
		Kind: "container", Role: "testing", Expired: true,
		OwnershipVerified: true, InventoryVerified: true, DependenciesChecked: true,
		RecoveryVerified: true, DataSafetyVerified: true, LifecycleVerified: true,
	}
	for _, tc := range []struct {
		code   string
		change func(*ProtectionEvidence)
	}{
		{"ownership-unverified", func(e *ProtectionEvidence) { e.OwnershipVerified = false }},
		{"inventory-unverified", func(e *ProtectionEvidence) { e.InventoryVerified = false }},
		{"dependencies-unverified", func(e *ProtectionEvidence) { e.DependenciesChecked = false }},
		{"recovery-unverified", func(e *ProtectionEvidence) { e.RecoveryVerified = false }},
		{"data-safety-unverified", func(e *ProtectionEvidence) { e.DataSafetyVerified = false }},
		{"lifecycle-unverified", func(e *ProtectionEvidence) { e.LifecycleVerified = false }},
		{"active-workload", func(e *ProtectionEvidence) { e.Active = true }},
		{"referenced-resource", func(e *ProtectionEvidence) { e.Referenced = true }},
		{"shared-dependency", func(e *ProtectionEvidence) { e.Shared = true }},
		{"rollback-resource", func(e *ProtectionEvidence) { e.Rollback = true }},
		{"persistent-data", func(e *ProtectionEvidence) { e.PersistentData = true }},
		{"recovery-artifact", func(e *ProtectionEvidence) { e.RecoveryArtifact = true }},
		{"pending-operation", func(e *ProtectionEvidence) { e.PendingOperation = true }},
		{"not-expired", func(e *ProtectionEvidence) { e.Expired = false }},
		{"protected-or-unknown-role", func(e *ProtectionEvidence) { e.Role = "production" }},
	} {
		t.Run(tc.code, func(t *testing.T) {
			e := base
			tc.change(&e)
			r, err := Protect(e)
			if err != nil || r.ReviewEligible || r.DeletionAuthorized || !slices.Contains(r.Blockers, tc.code) {
				t.Fatalf("blocker bypass: %+v %v", r, err)
			}
		})
	}
}

func TestProtectionUnknownAndVolume(t *testing.T) {
	r, err := Protect(ProtectionEvidence{Kind: "image"})
	if err != nil || r.ReviewEligible || r.DeletionAuthorized || len(r.Blockers) != 8 {
		t.Fatalf("unknown evidence accepted: %+v %v", r, err)
	}
	if _, err := Protect(ProtectionEvidence{Kind: "volume"}); err == nil {
		t.Fatal("volume accepted")
	}
}
