package retention

import "testing"

func TestDiscoveryReferencesAndAssignments(t *testing.T) {
	i := Object{"docker", "store-a", "image", "a"}
	j := Object{"podman", "store-b", "image", "a"}
	c := Object{"docker", "store-a", "container", "c"}
	rows := []Observation{{i, ""}, {j, ""}, {c, "a"}}
	assign := []Assignment{{i, "app/api", "production"}, {j, "app/api", "production"}, {c, "app/api", "production"}}
	r, err := Discover(true, rows, assign)
	if err != nil || !r.Audit.InventoryComplete || r.Audit.DeletionAuthorized ||
		r.ReferencedImages != 1 || r.UnreferencedImages != 1 || len(r.Audit.Findings) != 1 {
		t.Fatalf("unexpected report: %+v, %v", r, err)
	}
}

func TestDiscoveryUnknownOwnershipAndReferences(t *testing.T) {
	c := Object{"docker", "store-a", "container", "c"}
	i := Object{"docker", "store-a", "image", "a"}
	r, err := Discover(true, []Observation{{c, "missing"}}, []Assignment{{i, "app", "rollback"}})
	if err != nil || r.Audit.InventoryComplete || r.Audit.DeletionAuthorized ||
		r.MissingImageReferences != 1 || r.UnusedAssignments != 1 || r.Audit.Unclassified != 1 {
		t.Fatalf("unexpected incomplete report: %+v, %v", r, err)
	}
	r, err = Discover(true, []Observation{{c, ""}}, nil)
	if err != nil || r.Audit.InventoryComplete || r.MissingImageReferences != 1 {
		t.Fatalf("missing link was accepted: %+v, %v", r, err)
	}
}

func TestDiscoveryRejectsDuplicateAndAliasedStores(t *testing.T) {
	i := Object{"docker", "store-a", "image", "a"}
	j := Object{"podman", "store-a", "image", "a"}
	for _, rows := range [][]Observation{
		{{i, ""}, {i, ""}},
		{{i, ""}, {j, ""}},
		{{i, "unexpected"}},
	} {
		if _, err := Discover(true, rows, nil); err == nil {
			t.Fatal("invalid observation accepted")
		}
	}
	a := Assignment{i, "app", "rollback"}
	if _, err := Discover(true, nil, []Assignment{a, a}); err == nil {
		t.Fatal("duplicate registry assignment accepted")
	}
}
