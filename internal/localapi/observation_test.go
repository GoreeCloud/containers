package localapi

import (
	"context"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const previewEmpty = `{"readOnly":true,"total":0,"running":0,"created":0,"stopped":0,"uncertain":0,"recoveryRequired":false,"atomicSnapshot":false,"identityIntegrationVerified":false,"deploymentAuthorized":false}`

func TestPreviewProjection(t *testing.T) {
	o, e := projectPreview([]byte(previewEmpty), 200)
	if e != nil || o.Scope != "private-local-development-preview" || o.Total != 0 || o.RecoveryRequired {
		t.Fatal(o, e)
	}
	uncertain := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(previewEmpty, `"total":0`, `"total":1`), `"uncertain":0`, `"uncertain":1`), `"recoveryRequired":false`, `"recoveryRequired":true`)
	o, e = projectPreview([]byte(uncertain), 409)
	if e != nil || o.Uncertain != 1 || !o.RecoveryRequired {
		t.Fatal(o, e)
	}
	for _, raw := range []string{
		strings.Replace(previewEmpty, `"total":0`, `"total":1`, 1),
		strings.Replace(previewEmpty, `"total":0`, `"total":0,"total":0`, 1),
		strings.Replace(previewEmpty, `"total":0`, `"total":null`, 1),
		strings.Replace(previewEmpty, `"readOnly":true`, `"readOnly":false`, 1),
		strings.Replace(previewEmpty, `"identityIntegrationVerified":false`, `"identityIntegrationVerified":true`, 1),
		strings.Replace(previewEmpty, `"deploymentAuthorized":false`, `"deploymentAuthorized":true`, 1),
		strings.Replace(previewEmpty, `"total":0`, `"total":0,"host":"laptop"`, 1),
		previewEmpty + " {}", strings.Repeat(" ", 16385),
	} {
		if o, e := projectPreview([]byte(raw), 200); e == nil || o != (PreviewObservation{}) {
			t.Fatal("malformed observation accepted")
		}
	}
	if _, e := projectPreview([]byte(uncertain), 200); e == nil {
		t.Fatal("uncertainty concealed")
	}
	if _, e := projectPreview([]byte(previewEmpty), 503); e == nil {
		t.Fatal("unavailable converted to empty")
	}
}

func TestPreviewPrivateSocketProjection(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot only")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	// Fixture is a local Unix peer, not a live engine; reuse Query unchanged.
	// No network listener or container is launched.
	socket := filepath.Join(dir, "observation.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(socket, 0600); e != nil {
		listener.Close()
		t.Fatal(e)
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/runtime-summary" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(previewEmpty))
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() {
		_ = server.Close()
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			t.Error(e)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	o, e := ObservePreview(ctx, socket)
	if e != nil || o.Scope != "private-local-development-preview" || o.Total != 0 {
		t.Fatal(o, e)
	}
	alias := filepath.Join(dir, "alias.sock")
	if e = os.Symlink(socket, alias); e != nil {
		t.Fatal(e)
	}
	if o, e := ObservePreview(ctx, alias); e == nil || o != (PreviewObservation{}) {
		t.Fatal("alias accepted")
	}
	cancel()
	if o, e := ObservePreview(ctx, socket); e == nil || o != (PreviewObservation{}) {
		t.Fatal("cancelled observation accepted")
	}
}

func TestPreviewAdapterActualLocalServer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot only")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	state, err := engine.PrepareStateRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(state, "private-worker"), 0700); err != nil {
		t.Fatal(err)
	}
	runtime, err := engine.New("/usr/bin/runc", state, summaryRunner{})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(base, "runtime.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeRuntime(ctx, socket, state, runtime) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("server cleanup timeout")
		}
		if _, err := os.Lstat(socket); !os.IsNotExist(err) {
			t.Error("socket not removed")
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	o, err := ObservePreview(ctx, socket)
	if err != nil || o.Scope != "private-local-development-preview" || o.Total != 1 || o.Running != 1 || o.RecoveryRequired {
		t.Fatal(o, err)
	}
	// Inject a journal failure only in the disposable test state.
	_, err = engine.RunJournaledMutation(ctx, state, "pending", "create", func() ([]byte, error) { return nil, errors.New("synthetic") })
	if err == nil {
		t.Fatal("expected synthetic failure")
	}
	o, err = ObservePreview(ctx, socket)
	if err != nil || !o.RecoveryRequired || o.Uncertain < 1 {
		t.Fatal(o, err)
	}
}
