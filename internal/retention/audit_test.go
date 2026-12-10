package retention

import (
	"reflect"
	"testing"
)

func TestAggregateAcrossEngines(t *testing.T) {
	s := Snapshot{Complete: true, Resources: []Resource{
		{"docker", "rootful", "a", "drive/api", "image", "production"},
		{"podman", "rootless", "a", "drive/api", "image", "production"},
		{"goreecloud", "local", "b", "drive/api", "image", "rollback"},
		{"docker", "rootful", "c", "drive/api", "image", "rollback"},
		{"docker", "rootful", "d", "drive/api", "image", "rollback"},
		{"docker", "rootful", "e", "drive/api", "container", "failed"},
		{"docker", "rootful", "f", "drive/web", "image", "production"},
	}}
	r, err := Audit(s)
	want := []Finding{
		{"drive/api", "container", "failed", 1, 0},
		{"drive/api", "image", "production", 2, 1},
		{"drive/api", "image", "rollback", 3, 2},
	}
	if err != nil || !reflect.DeepEqual(r.Findings, want) || !r.ReadOnly ||
		r.DeletionAuthorized || !r.InventoryComplete {
		t.Fatalf("unexpected audit: %+v, %v", r, err)
	}
}

func TestUnknownAndIncomplete(t *testing.T) {
	for _, row := range []Resource{
		{"docker", "local", "a", "", "image", "production"},
		{"podman", "local", "b", "drive", "container", "unknown"},
	} {
		r, err := Audit(Snapshot{Complete: true, Resources: []Resource{row}})
		if err != nil || r.Unclassified != 1 || r.InventoryComplete || r.DeletionAuthorized {
			t.Fatalf("unknown resource must block complete coverage: %+v, %v", r, err)
		}
	}
	r, err := Audit(Snapshot{})
	if err != nil || r.InventoryComplete || r.DeletionAuthorized || !r.ReadOnly {
		t.Fatalf("incomplete empty inventory: %+v, %v", r, err)
	}
}

func TestRejectInvalidAndDuplicate(t *testing.T) {
	row := Resource{"docker", "local", "a", "drive", "image", "testing"}
	for _, rows := range [][]Resource{
		{row, row},
		{{"other", "local", "a", "drive", "image", "testing"}},
		{{"docker", "", "a", "drive", "image", "testing"}},
		make([]Resource, 100001),
	} {
		if _, err := Audit(Snapshot{Resources: rows}); err == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}

func TestTestAndDevelopmentLimits(t *testing.T) {
	rows := []Resource{
		{"docker", "a", "1", "app", "image", "testing"},
		{"podman", "b", "2", "app", "image", "testing"},
		{"docker", "a", "3", "app", "container", "development"},
		{"docker", "b", "4", "app", "container", "development"},
		{"docker", "a", "5", "app", "container", "stopped-production"},
	}
	r, err := Audit(Snapshot{Complete: true, Resources: rows})
	if err != nil || len(r.Findings) != 3 || r.DeletionAuthorized {
		t.Fatalf("unexpected findings: %+v, %v", r, err)
	}
}
