package stack

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func catalogFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	raw := []byte("{\n  \"apiVersion\": \"goreecloud.containers/v1alpha1\",\n  \"kind\": \"Stack\",\n  \"metadata\": { \"name\": \"synthetic-preview\" },\n  \"services\": [\n    {\n      \"name\": \"web\",\n      \"image\": \"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\n      \"replicas\": 1,\n      \"dependsOn\": [\"db\"],\n      \"resources\": { \"cpuMilli\": 250, \"memoryBytes\": 33554432 },\n      \"security\": { \"runAsNonRoot\": true, \"readOnlyRootFilesystem\": true, \"network\": \"isolated\" }\n    },\n    {\n      \"name\": \"db\",\n      \"image\": \"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\n      \"replicas\": 1,\n      \"resources\": { \"cpuMilli\": 250, \"memoryBytes\": 33554432 },\n      \"security\": { \"runAsNonRoot\": true, \"readOnlyRootFilesystem\": true, \"network\": \"isolated\" }\n    }\n  ]\n}\n")
	b, e := json.Marshal(catalogDeclaration{APIVersion: APIVersion, Kind: "ApplicationCatalog", Applications: []json.RawMessage{raw}})
	if e != nil {
		t.Fatal(e)
	}
	return b, digestBytes(b)
}
func TestCatalogInstallUninstallPlans(t *testing.T) {
	b, pin := catalogFixture(t)
	c, e := parseCatalog(b, pin)
	if e != nil {
		t.Fatal(e)
	}
	a, _, e := c.plan("synthetic-preview", "install")
	if e != nil {
		t.Fatal(e)
	}
	z, _, e := c.plan("synthetic-preview", "uninstall")
	if e != nil {
		t.Fatal(e)
	}
	if len(a.Waves) != 2 || !reflect.DeepEqual(a.Waves[0], z.Waves[1]) || !reflect.DeepEqual(a.Waves[1], z.Waves[0]) || a.OperationSHA256 == z.OperationSHA256 || a.DeploymentAuthorized || z.DeletesPersistentData || z.LiveStateVerified {
		t.Fatal(a, z)
	}
	if _, _, e = c.plan("missing", "install"); e == nil {
		t.Fatal("unknown application")
	}
}
func TestCatalogRejectsInvalidOrDuplicate(t *testing.T) {
	b, pin := catalogFixture(t)
	if _, e := parseCatalog(b, pin+"0"); e == nil {
		t.Fatal("wrong pin")
	}
	var d catalogDeclaration
	if e := json.Unmarshal(b, &d); e != nil {
		t.Fatal(e)
	}
	d.Applications = append(d.Applications, d.Applications[0])
	b, _ = json.Marshal(d)
	if _, e := parseCatalog(b, digestBytes(b)); e == nil {
		t.Fatal("duplicate")
	}
}
func TestCatalogPrivateAndOperationPin(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	b, pin := catalogFixture(t)
	path := filepath.Join(dir, "catalog.json")
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := PlanApplication(path, pin, "synthetic-preview", "install")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = reviewCatalogOperation(path, pin, "synthetic-preview", "uninstall", r.OperationSHA256); e == nil {
		t.Fatal("install pin admitted removal")
	}
	if _, _, e = reviewCatalogOperation(path, pin, "synthetic-preview", "install", r.OperationSHA256); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = ListCatalog(path, pin); e == nil {
		t.Fatal("public catalog")
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(path, filepath.Join(dir, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e = ListCatalog(filepath.Join(dir, "alias"), pin); e == nil {
		t.Fatal("symlink catalog")
	}
}
