package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/GoreeCloud/containers/internal/engine"
)

type catalogDeclaration struct {
	APIVersion   string            `json:"apiVersion"`
	Kind         string            `json:"kind"`
	Applications []json.RawMessage `json:"applications"`
}
type CatalogEntry struct {
	Name               string `json:"name"`
	SpecSHA256         string `json:"specSHA256"`
	InstancePlanSHA256 string `json:"instancePlanSHA256"`
	Instances          int    `json:"instances"`
	TotalCPUMilli      int64  `json:"totalCpuMilli"`
	TotalMemoryBytes   int64  `json:"totalMemoryBytes"`
}
type CatalogReport struct {
	ReadOnly             bool           `json:"readOnly"`
	CatalogSHA256        string         `json:"catalogSHA256"`
	Applications         []CatalogEntry `json:"applications"`
	DeploymentAuthorized bool           `json:"deploymentAuthorized"`
}
type ApplicationPlan struct {
	ReadOnly              bool         `json:"readOnly"`
	CatalogSHA256         string       `json:"catalogSHA256"`
	Action                string       `json:"action"`
	Application           CatalogEntry `json:"application"`
	OperationSHA256       string       `json:"operationSHA256"`
	Waves                 [][]string   `json:"waves"`
	DeletesPersistentData bool         `json:"deletesPersistentData"`
	LiveStateVerified     bool         `json:"liveStateVerified"`
	DeploymentAuthorized  bool         `json:"deploymentAuthorized"`
}
type catalogSnapshot struct {
	report CatalogReport
	specs  map[string]Spec
}

func parseCatalog(raw []byte, pin string) (catalogSnapshot, error) {
	var c catalogSnapshot
	if len(raw) == 0 || len(raw) > 1<<20 || !imagePattern.MatchString(pin) || digestBytes(raw) != pin {
		return c, errors.New("catalog digest or size invalid")
	}
	if e := rejectDuplicate(raw); e != nil {
		return c, errors.New("ambiguous application catalog")
	}
	var d catalogDeclaration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&d); e != nil {
		return c, errors.New("invalid catalog")
	}
	if e := dec.Decode(new(any)); e != io.EOF {
		return c, errors.New("trailing catalog content")
	}
	if d.APIVersion != APIVersion || d.Kind != "ApplicationCatalog" || len(d.Applications) < 1 || len(d.Applications) > 16 {
		return c, errors.New("invalid catalog version or application count")
	}
	c = catalogSnapshot{report: CatalogReport{ReadOnly: true, CatalogSHA256: pin, Applications: []CatalogEntry{}}, specs: map[string]Spec{}}
	for _, rawSpec := range d.Applications {
		s, e := Parse(rawSpec)
		if e != nil {
			return catalogSnapshot{}, errors.New("invalid catalog stack")
		}
		if _, ok := c.specs[s.Metadata.Name]; ok {
			return catalogSnapshot{}, errors.New("duplicate application")
		}
		p, e := PlanInstances(s)
		if e != nil {
			return catalogSnapshot{}, e
		}
		resources, e := DryRun(s)
		if e != nil {
			return catalogSnapshot{}, e
		}
		c.specs[s.Metadata.Name] = s
		c.report.Applications = append(c.report.Applications, CatalogEntry{s.Metadata.Name, p.SpecSHA256, p.PlanSHA256, p.InstanceCount, resources.TotalCPUMilli, resources.TotalMemoryBytes})
	}
	sort.Slice(c.report.Applications, func(i, j int) bool { return c.report.Applications[i].Name < c.report.Applications[j].Name })
	return c, nil
}
func loadCatalog(path, pin string) (catalogSnapshot, error) {
	var c catalogSnapshot
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return c, errors.New("absolute private catalog path required")
	}
	parent := filepath.Dir(path)
	info, e := privateExerciseDir(parent)
	if e != nil {
		return c, e
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return c, e
	}
	defer root.Close()
	now, e := root.Stat(".")
	if e != nil || !os.SameFile(info, now) {
		return c, errors.New("catalog parent changed")
	}
	raw, initial, e := readPrivateRecord(root, filepath.Base(path), 1<<20)
	if e != nil {
		return c, e
	}
	c, e = parseCatalog(raw, pin)
	if e != nil {
		return catalogSnapshot{}, e
	}
	again, j, e := readPrivateRecord(root, filepath.Base(path), 1<<20)
	current, err := privateExerciseDir(parent)
	if e != nil || err != nil || !os.SameFile(info, current) || !samePrivateRecord(initial, j) || !bytes.Equal(raw, again) {
		return catalogSnapshot{}, errors.New("catalog changed during review")
	}
	return c, nil
}
func ListCatalog(path, pin string) (CatalogReport, error) {
	c, e := loadCatalog(path, pin)
	return c.report, e
}
func (c catalogSnapshot) plan(name, action string) (ApplicationPlan, Spec, error) {
	var r ApplicationPlan
	s, ok := c.specs[name]
	if !ok || action != "install" && action != "uninstall" {
		return r, Spec{}, errors.New("unknown application or operation")
	}
	p, e := PlanInstances(s)
	if e != nil {
		return r, Spec{}, e
	}
	var entry CatalogEntry
	for _, a := range c.report.Applications {
		if a.Name == name {
			entry = a
			break
		}
	}
	if entry.InstancePlanSHA256 != p.PlanSHA256 {
		return r, Spec{}, errors.New("catalog plan mismatch")
	}
	r = ApplicationPlan{ReadOnly: true, CatalogSHA256: c.report.CatalogSHA256, Action: action, Application: entry, Waves: [][]string{}}
	if action == "uninstall" {
		r.Waves = p.StopWaves
	} else {
		for _, wave := range p.StartWaves {
			ids := []string{}
			for _, i := range wave.Instances {
				ids = append(ids, i.ID)
			}
			r.Waves = append(r.Waves, ids)
		}
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return ApplicationPlan{}, Spec{}, e
	}
	r.OperationSHA256 = digestBytes(raw)
	return r, s, nil
}
func PlanApplication(path, pin, name, action string) (ApplicationPlan, error) {
	c, e := loadCatalog(path, pin)
	if e != nil {
		return ApplicationPlan{}, e
	}
	r, _, e := c.plan(name, action)
	return r, e
}
func reviewCatalogOperation(path, pin, name, action, operationPin string) (ApplicationPlan, Spec, error) {
	c, e := loadCatalog(path, pin)
	if e != nil {
		return ApplicationPlan{}, Spec{}, e
	}
	p, s, e := c.plan(name, action)
	if e != nil {
		return ApplicationPlan{}, Spec{}, e
	}
	if !imagePattern.MatchString(operationPin) || p.OperationSHA256 != operationPin {
		return ApplicationPlan{}, Spec{}, errors.New("independent application operation pin mismatch")
	}
	return p, s, nil
}

// InstallCatalogLocal reuses the restricted stack executor; the caller
// supplies the original independent admission and image store. No fetching,
// secrets, persistent volumes, remote grant or production authorization.
func InstallCatalogLocal(ctx context.Context, path, pin, name, operationPin, admission, admissionPin, store, parent, binary, mapping string) (ExerciseReport, error) {
	p, s, e := reviewCatalogOperation(path, pin, name, "install", operationPin)
	if e != nil {
		return ExerciseReport{}, e
	}
	if ctx == nil || os.Geteuid() == 0 {
		return ExerciseReport{}, errors.New("nonroot staging required")
	}
	if e = engine.VerifyManagedStaging(ctx); e != nil {
		return ExerciseReport{}, e
	}
	_, ip, _, e := LoadExercise(s, admission, admissionPin)
	if e != nil || ip.PlanSHA256 != p.Application.InstancePlanSHA256 {
		return ExerciseReport{}, errors.New("exact application admission required")
	}
	return StartLocal(ctx, s, admission, admissionPin, store, parent, binary, mapping)
}

// UninstallCatalogLocal removes only the exact selected runtime generation,
// using the existing stop/delete journal. It never deletes the image store,
// volume store, session evidence, or arbitrary files.
func UninstallCatalogLocal(ctx context.Context, path, pin, name, operationPin, admission, admissionPin, dir, receipt, binary, mapping string) (LocalSessionReport, error) {
	r := LocalSessionReport{RecoveryReviewRequired: true}
	p, s, e := reviewCatalogOperation(path, pin, name, "uninstall", operationPin)
	if e != nil {
		return r, e
	}
	if ctx == nil || os.Geteuid() == 0 {
		return r, errors.New("nonroot staging required")
	}
	if e = engine.VerifyManagedStaging(ctx); e != nil {
		return r, e
	}
	_, ip, _, e := LoadExercise(s, admission, admissionPin)
	if e != nil || ip.PlanSHA256 != p.Application.InstancePlanSHA256 {
		return r, errors.New("exact application admission required")
	}
	// The receipt match occurs inside the existing session and mapping
	// leases before runtime mutation, not in an independent status call.
	return manageLocalWithPolicy(ctx, dir, receipt, binary, localStop, nil, nil, nil, &restartReview{plan: ip.PlanSHA256, admission: admissionPin, mapping: mapping})
}
