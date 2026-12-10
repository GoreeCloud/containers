// Package retention evaluates normalized, caller-supplied inventory without
// accessing a runtime, executing commands, or authorizing resource deletion.
package retention

import (
	"errors"
	"sort"
)

// Resource identifies one physical local object, not a tag. Store must
// distinguish independent rootless/rootful stores and engine contexts.
// Component is a trusted canonical application/component ID, or empty when
// ownership is unresolved. Shared ownership must be resolved upstream.
type Resource struct {
	Engine    string
	Store     string
	ID        string
	Component string
	Kind      string
	Role      string
}

// Snapshot describes exactly one host. Complete is a caller assertion,
// not proof of provenance or an atomic inventory.
type Snapshot struct {
	Complete  bool
	Resources []Resource
}

type Finding struct {
	Component string
	Kind      string
	Role      string
	Count     int
	Limit     int
}

type Report struct {
	ReadOnly             bool
	DeletionAuthorized   bool
	InventoryComplete    bool
	Unclassified         int
	Findings             []Finding
}

// Audit reports observed excess across all engines and stores on one host.
// No finding, including an excess in a zero-retention role, is evidence
// that an object can safely be removed.
func Audit(snapshot Snapshot) (Report, error) {
	if len(snapshot.Resources) > 100000 {
		return Report{}, errors.New("retention inventory bound exceeded")
	}
	limits := map[string]map[string]int{
		"image": {
			"production": 1, "rollback": 2, "development": 1,
			"testing": 1, "failed": 0,
		},
		"container": {
			"production": 1, "stopped-production": 0,
			"development": 1, "testing": 1, "failed": 0, "orphaned": 0,
		},
	}
	type identity struct{ engine, store, kind, id string }
	type group struct{ component, kind, role string }
	seen := make(map[identity]bool)
	counts := make(map[group]int)
	report := Report{ReadOnly: true, InventoryComplete: snapshot.Complete, Findings: []Finding{}}
	for _, r := range snapshot.Resources {
		if (r.Engine != "docker" && r.Engine != "podman" && r.Engine != "goreecloud") ||
			r.Store == "" || r.ID == "" || len(r.Store) > 512 || len(r.ID) > 512 ||
			len(r.Component) > 512 || (r.Kind != "image" && r.Kind != "container") {
			return Report{}, errors.New("invalid retention resource identity")
		}
		key := identity{r.Engine, r.Store, r.Kind, r.ID}
		if seen[key] {
			return Report{}, errors.New("duplicate retention resource identity")
		}
		seen[key] = true
		_, knownRole := limits[r.Kind][r.Role]
		if r.Component == "" || !knownRole {
			report.Unclassified++
			report.InventoryComplete = false
			continue
		}
		counts[group{r.Component, r.Kind, r.Role}]++
	}
	for k, count := range counts {
		limit := limits[k.kind][k.role]
		if count > limit {
			report.Findings = append(report.Findings, Finding{k.component, k.kind, k.role, count, limit})
		}
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Role < b.Role
	})
	return report, nil
}
