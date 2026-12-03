package localapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestTLSPreviewScopedHandler(t *testing.T) {
	calls := 0
	h := tlsPreviewHandler("127.0.0.1:1234", map[string]bool{"health": true}, func(_ context.Context, ep string) (json.RawMessage, int, error) {
		calls++
		return json.RawMessage(`{"apiVersion":"v1","readOnly":true,"identityIntegrationVerified":false,"deploymentAuthorized":false}`), 200, nil
	})
	for _, v := range []struct {
		method, path, host, origin string
		verified                   bool
		status                     int
	}{
		{"GET", "/v1/health", "127.0.0.1:1234", "", true, 200},
		{"GET", "/v1/journal", "127.0.0.1:1234", "", true, 403},
		{"POST", "/v1/health", "127.0.0.1:1234", "", true, 400},
		{"GET", "/v1/health?x=1", "127.0.0.1:1234", "", true, 400},
		{"GET", "/v1/health", "other", "", true, 400},
		{"GET", "/v1/health", "127.0.0.1:1234", "https://other", true, 400},
		{"GET", "/v1/health", "127.0.0.1:1234", "", false, 400},
	} {
		r := httptest.NewRequest(v.method, v.path, nil)
		r.Host = v.host
		r.Header.Set("Origin", v.origin)
		if v.verified {
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != v.status {
			t.Fatalf("%v got %d", v, w.Code)
		}
	}
	if calls != 1 {
		t.Fatal("unauthorized upstream call")
	}
}
func TestTLSPreviewCredentialAndScopes(t *testing.T) {
	for _, bad := range []string{"", "health,health", "health,install", "*", "health, journal"} {
		if _, e := previewScopes(bad); e == nil {
			t.Fatal("invalid scope")
		}
	}
	if _, e := previewScopes("health,journal"); e != nil {
		t.Fatal(e)
	}
	if _, e := previewTLS(nil, nil, nil, "bad"); e == nil {
		t.Fatal("bad pin")
	}
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "key")
	if e := os.WriteFile(p, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := previewCredential(p); e != nil || string(b) != "fixture" {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := previewCredential(p); e == nil {
		t.Fatal("public key file")
	}
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(p, filepath.Join(d, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := previewCredential(filepath.Join(d, "alias")); e == nil {
		t.Fatal("symlink key")
	}
}
