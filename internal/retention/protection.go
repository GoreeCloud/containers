package retention

import "errors"

// ProtectionEvidence is a normalized observation, not an attestation.
// The caller must authenticate every assertion and recheck it under lock
// before any future mutation. Unknown facts are represented by false gates.
type ProtectionEvidence struct {
	OwnershipVerified   bool
	InventoryVerified   bool
	DependenciesChecked bool
	RecoveryVerified    bool
	DataSafetyVerified  bool
	LifecycleVerified   bool
	Active              bool
	Referenced          bool
	Shared              bool
	Rollback            bool
	PersistentData      bool
	RecoveryArtifact    bool
	PendingOperation    bool
	Expired             bool
	Role                string
	Kind                string
}

type ProtectionReport struct {
	ReadOnly             bool
	DeletionAuthorized   bool
	ReviewEligible       bool
	Blockers             []string
}

// Protect evaluates explicit evidence only. ReviewEligible means that the
// record may advance to further human/operator review, never to deletion.
func Protect(e ProtectionEvidence) (ProtectionReport, error) {
	if e.Kind != "image" && e.Kind != "container" {
		return ProtectionReport{}, errors.New("unsupported resource kind")
	}
	r := ProtectionReport{ReadOnly: true, Blockers: []string{}}
	checks := []struct {
		block bool
		code  string
	}{
		{!e.OwnershipVerified, "ownership-unverified"},
		{!e.InventoryVerified, "inventory-unverified"},
		{!e.DependenciesChecked, "dependencies-unverified"},
		{!e.RecoveryVerified, "recovery-unverified"},
		{!e.DataSafetyVerified, "data-safety-unverified"},
		{!e.LifecycleVerified, "lifecycle-unverified"},
		{e.Active, "active-workload"},
		{e.Referenced, "referenced-resource"},
		{e.Shared, "shared-dependency"},
		{e.Rollback, "rollback-resource"},
		{e.PersistentData, "persistent-data"},
		{e.RecoveryArtifact, "recovery-artifact"},
		{e.PendingOperation, "pending-operation"},
		{!e.Expired, "not-expired"},
		{e.Role != "development" && e.Role != "testing" && e.Role != "failed", "protected-or-unknown-role"},
	}
	for _, check := range checks {
		if check.block {
			r.Blockers = append(r.Blockers, check.code)
		}
	}
	r.ReviewEligible = len(r.Blockers) == 0
	return r, nil
}
