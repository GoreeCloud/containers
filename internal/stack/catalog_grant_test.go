package stack

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCatalogGrantCanonicalAndPins(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	g := CatalogGrant{Version: 1, Action: "install", Catalog: "/private/catalog.json", CatalogSHA256: pin, Application: "fixture", OperationSHA256: pin, Admission: "/private/admission.json", AdmissionSHA256: pin, StoreOrSession: "/private/store", ParentOrReceipt: "/private/sessions", Mapping: "/private/leases", ClientSHA256: pin, BootSHA256: pin, CgroupSHA256: pin}
	b, _ := json.Marshal(g)
	v, e := parseCatalogGrant(b, digestBytes(b))
	if e != nil || v != g {
		t.Fatal(v, e)
	}
	if _, e = parseCatalogGrant(b, pin); e == nil {
		t.Fatal("wrong digest")
	}
	for _, raw := range [][]byte{append(b, 10), []byte(strings.Replace(string(b), "\"version\":1", "\"version\":1,\"version\":1", 1))} {
		if _, e = parseCatalogGrant(raw, digestBytes(raw)); e == nil {
			t.Fatal("ambiguous input")
		}
	}
	for _, kind := range []string{"relative", "uninstall", "action", "client"} {
		v := g
		switch kind {
		case "relative":
			v.Catalog = "catalog.json"
		case "uninstall":
			v.Action = "uninstall"
		case "action":
			v.Action = "delete"
		case "client":
			v.ClientSHA256 = ""
		}
		raw, _ := json.Marshal(v)
		if _, e = parseCatalogGrant(raw, digestBytes(raw)); e == nil {
			t.Fatal(kind)
		}
	}
}
