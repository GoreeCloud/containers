package retention

import "errors"

// Object identifies a physical object in a canonical local store. A store
// identifier must be stable and assigned independently of untrusted labels.
type Object struct {
	Engine string
	Store  string
	Kind   string
	ID     string
}

// Observation contains only identity and container-to-image linkage.
// ImageID is mandatory for containers and empty for images.
type Observation struct {
	Object
	ImageID string
}

// Assignment comes from a trusted operator registry, never from a tag or
// self-declared container label. Authenticating that registry is upstream.
type Assignment struct {
	Object
	Component string
	Role      string
}

type DiscoveryReport struct {
	Audit                  Report
	ReferencedImages       int
	UnreferencedImages     int
	MissingImageReferences int
	UnusedAssignments      int
}

func validObject(o Object) bool {
	return (o.Engine == "docker" || o.Engine == "podman" || o.Engine == "goreecloud") &&
		(o.Kind == "image" || o.Kind == "container") &&
		o.Store != "" && len(o.Store) <= 512 && o.ID != "" && len(o.ID) <= 512
}

// Discover reconciles a single-host observation. It makes no runtime calls,
// never authorizes deletion and treats all observed containers, including
// stopped ones, as image dependencies. An unreferenced image is not a
// removal candidate. Complete remains an upstream assertion.
func Discover(complete bool, observed []Observation, assignments []Assignment) (DiscoveryReport, error) {
	if len(observed) > 100000 || len(assignments) > 100000 {
		return DiscoveryReport{}, errors.New("discovery inventory bound exceeded")
	}
	known := make(map[Object]Assignment)
	for _, a := range assignments {
		if !validObject(a.Object) || a.Component == "" || len(a.Component) > 512 || len(a.Role) > 512 {
			return DiscoveryReport{}, errors.New("invalid registry assignment")
		}
		if _, exists := known[a.Object]; exists {
			return DiscoveryReport{}, errors.New("duplicate registry assignment")
		}
		known[a.Object] = a
	}
	seen := make(map[Object]bool)
	refs := make(map[Object]bool)
	stores := make(map[string]string)
	snapshot := Snapshot{Complete: complete}
	var report DiscoveryReport
	for _, o := range observed {
		if !validObject(o.Object) || seen[o.Object] ||
			(o.Kind == "image" && o.ImageID != "") || len(o.ImageID) > 512 {
			return DiscoveryReport{}, errors.New("invalid or duplicate observation")
		}
		if engine, ok := stores[o.Store]; ok && engine != o.Engine {
			return DiscoveryReport{}, errors.New("canonical store reported by multiple engines")
		}
		stores[o.Store] = o.Engine
		seen[o.Object] = true
		a := known[o.Object]
		snapshot.Resources = append(snapshot.Resources, Resource{
			Engine: o.Engine, Store: o.Store, ID: o.ID, Kind: o.Kind,
			Component: a.Component, Role: a.Role,
		})
		if o.Kind == "container" {
			if o.ImageID == "" {
				report.MissingImageReferences++
			} else {
				refs[Object{o.Engine, o.Store, "image", o.ImageID}] = true
			}
		}
	}
	for _, o := range observed {
		if o.Kind == "image" {
			if refs[o.Object] {
				report.ReferencedImages++
			} else {
				report.UnreferencedImages++
			}
		} else if o.ImageID != "" && !seen[Object{o.Engine, o.Store, "image", o.ImageID}] {
			report.MissingImageReferences++
		}
	}
	for o := range known {
		if !seen[o] {
			report.UnusedAssignments++
		}
	}
	if report.MissingImageReferences > 0 || report.UnusedAssignments > 0 {
		snapshot.Complete = false
	}
	audit, err := Audit(snapshot)
	if err != nil {
		return DiscoveryReport{}, err
	}
	report.Audit = audit
	return report, nil
}
