package retention

import (
	"testing"
	"time"
)

func TestExpiryPolicy(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name, kind, role string
		e                ExpiryEvidence
		want             bool
	}{
		{"dev boundary", "image", "development", ExpiryEvidence{Verified: true, LastActivity: now.Add(-72 * time.Hour)}, true},
		{"dev early", "container", "development", ExpiryEvidence{Verified: true, LastActivity: now.Add(-71 * time.Hour)}, false},
		{"test image boundary", "image", "testing", ExpiryEvidence{Verified: true, LastActivity: now.Add(-24 * time.Hour)}, true},
		{"test image early", "image", "testing", ExpiryEvidence{Verified: true, LastActivity: now.Add(-23 * time.Hour)}, false},
		{"test completed", "container", "testing", ExpiryEvidence{Verified: true, CompletedAt: now}, true},
		{"test later activity", "container", "testing", ExpiryEvidence{Verified: true, CompletedAt: now.Add(-time.Hour), LastActivity: now}, false},
		{"failed diagnosed", "image", "failed", ExpiryEvidence{Verified: true, CompletedAt: now, DiagnosticsRetained: true}, true},
		{"failed undiagnosed", "image", "failed", ExpiryEvidence{Verified: true, CompletedAt: now}, false},
		{"unverified", "image", "testing", ExpiryEvidence{LastActivity: now.Add(-48 * time.Hour)}, false},
		{"future", "container", "testing", ExpiryEvidence{Verified: true, CompletedAt: now.Add(time.Hour)}, false},
		{"missing", "image", "testing", ExpiryEvidence{Verified: true}, false},
		{"rollback", "image", "rollback", ExpiryEvidence{Verified: true, LastActivity: now.Add(-100 * time.Hour)}, false},
		{"unsupported", "volume", "testing", ExpiryEvidence{Verified: true, LastActivity: now.Add(-100 * time.Hour)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Expired(tc.kind, tc.role, tc.e, now); got != tc.want {
				t.Fatalf("expired=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestPlanReviewDerivesProtection(t *testing.T) {
	now := time.Unix(1800000000, 0)
	image := Object{"docker", "local", "image", "a"}
	free := Object{"docker", "local", "image", "b"}
	container := Object{"docker", "local", "container", "c"}
	observed := []Observation{{image, ""}, {free, ""}, {container, "a"}}
	assignments := []Assignment{{image, "app/api", "testing"}, {free, "app/api", "testing"}, {container, "app/api", "production"}}
	p := ProtectionEvidence{OwnershipVerified: true, InventoryVerified: true,
		DependenciesChecked: true, RecoveryVerified: true, DataSafetyVerified: true,
		LifecycleVerified: true, Expired: true, Role: "testing", Kind: "image"}
	e := ExpiryEvidence{Verified: true, LastActivity: now.Add(-48 * time.Hour)}
	evidence := []ReviewEvidence{{image, p, e}, {free, p, e}, {container, p, e}}
	r, err := PlanReview(true, observed, assignments, evidence, now)
	if err != nil || !r.ReadOnly || r.DeletionAuthorized || r.ReviewEligible != 1 ||
		r.Protected != 2 || r.BlockerCounts["referenced-resource"] != 1 ||
		r.BlockerCounts["protected-or-unknown-role"] != 1 || len(r.Discovery.Audit.Findings) != 1 {
		t.Fatalf("unexpected plan: %+v %v", r, err)
	}
	r, err = PlanReview(false, observed, assignments, evidence, now)
	if err != nil || r.ReviewEligible != 0 || r.Protected != 3 || r.DeletionAuthorized {
		t.Fatalf("incomplete inventory bypass: %+v %v", r, err)
	}
	r, err = PlanReview(true, observed, assignments, nil, now)
	if err != nil || r.ReviewEligible != 0 || r.Protected != 3 {
		t.Fatalf("missing evidence bypass: %+v %v", r, err)
	}
	if _, err = PlanReview(true, observed, assignments, append(evidence, evidence[0]), now); err == nil {
		t.Fatal("duplicate evidence accepted")
	}
	if _, err = PlanReview(true, observed, assignments, []ReviewEvidence{{Object: Object{"podman", "other", "image", "x"}}}, now); err == nil {
		t.Fatal("unobserved evidence accepted")
	}
}
