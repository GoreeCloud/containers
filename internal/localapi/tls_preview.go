package localapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

func previewCredential(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute private credential required")
	}
	parent := filepath.Dir(path)
	real, e := filepath.EvalSymlinks(parent)
	if e != nil || real != parent {
		return nil, errors.New("unsafe credential parent")
	}
	info, e := os.Lstat(parent)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("private credential parent required")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("credential parent ownership mismatch")
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	anchored, e := root.Stat(".")
	if e != nil || !os.SameFile(info, anchored) {
		return nil, errors.New("credential parent changed")
	}
	base := filepath.Base(path)
	before, e := root.Lstat(base)
	if e != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() < 1 || before.Size() > 64<<10 {
		return nil, errors.New("private bounded credential file required")
	}
	st, ok = before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("unsafe credential file")
	}
	f, e := regularinput.Open(root, base, before)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if e != nil || int64(len(raw)) != before.Size() {
		return nil, errors.New("credential read changed")
	}
	after, e := f.Stat()
	current, err := root.Lstat(base)
	p, pe := os.Lstat(parent)
	if e != nil || err != nil || pe != nil || !regularinput.SameRevision(before, after) || !regularinput.SameRevision(before, current) || !os.SameFile(info, p) {
		return nil, errors.New("credential identity changed")
	}
	return raw, nil
}
func previewScopes(raw string) (map[string]bool, error) {
	scopes := map[string]bool{}
	for _, s := range strings.Split(raw, ",") {
		switch s {
		case "health", "journal", "runtime-summary", "host-resources":
		default:
			return nil, errors.New("invalid TLS preview scope")
		}
		if scopes[s] {
			return nil, errors.New("duplicate TLS preview scope")
		}
		scopes[s] = true
	}
	return scopes, nil
}
func previewTLS(certPEM, keyPEM, caPEM []byte, pin string) (*tls.Config, error) {
	if len(pin) != 71 || !strings.HasPrefix(pin, "sha256:") || pin != strings.ToLower(pin) {
		return nil, errors.New("exact client certificate SHA256 required")
	}
	expected, e := hex.DecodeString(pin[7:])
	if e != nil || len(expected) != 32 {
		return nil, errors.New("invalid client certificate pin")
	}
	cert, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		return nil, errors.New("invalid server key pair")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid client CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			return errors.New("verified client certificate required")
		}
		actual := sha256.Sum256(s.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
			return errors.New("unadmitted client certificate")
		}
		return nil
	}}, nil
}

type previewQuery func(context.Context, string) (json.RawMessage, int, error)

func tlsPreviewHandler(host string, scopes map[string]bool, q previewQuery) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Host != host || r.Method != "GET" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.IsAbs() || r.Header.Get("Origin") != "" {
			http.Error(w, "unsupported request", http.StatusBadRequest)
			return
		}
		endpoint := strings.TrimPrefix(r.URL.Path, "/v1/")
		if r.URL.Path != "/v1/"+endpoint || !scopes[endpoint] {
			http.Error(w, "scope denied", http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		raw, status, e := q(ctx, endpoint)
		if e != nil || len(raw) > 16384 || (status != 200 && status != 409) {
			http.Error(w, "observation unavailable", http.StatusServiceUnavailable)
			return
		}
		safe, e := validateResponse(raw, endpoint, status)
		if e != nil {
			http.Error(w, "observation rejected", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(safe)
	})
}

// ServeTLSPreview is a loopback-only proof of certificate authentication
// and scoped forwarding. No identity integration, remote exposure, CORS,
// cookies, mutation, automatic credential renewal or public listener.
func ServeTLSPreview(ctx context.Context, socket, certPath, keyPath, caPath, pin, scope string, port int, ready func(string) error) error {
	if ctx == nil || os.Geteuid() == 0 || port < 0 || port > 65535 || port > 0 && port < 1024 || ready == nil {
		return errors.New("nonroot loopback preview required")
	}
	scopes, e := previewScopes(scope)
	if e != nil {
		return e
	}
	cert, e := previewCredential(certPath)
	if e != nil {
		return e
	}
	key, e := previewCredential(keyPath)
	if e != nil {
		return e
	}
	ca, e := previewCredential(caPath)
	if e != nil {
		return e
	}
	conf, e := previewTLS(cert, key, ca, pin)
	if e != nil {
		return e
	}
	// Validate the same-UID upstream before opening any listener.
	if _, _, e = Query(ctx, socket, "health"); e != nil {
		return errors.New("private upstream not verified")
	}
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		return errors.New("loopback listener unavailable")
	}
	defer l.Close()
	host := l.Addr().String()
	bounded, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	s := &http.Server{Handler: tlsPreviewHandler(host, scopes, func(c context.Context, ep string) (json.RawMessage, int, error) { return Query(c, socket, ep) }), TLSConfig: conf, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	s.SetKeepAlivesEnabled(false)
	if e = ready(host); e != nil {
		return e
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-bounded.Done():
			stop, finish := context.WithTimeout(context.Background(), 5*time.Second)
			defer finish()
			if s.Shutdown(stop) != nil {
				_ = s.Close()
			}
		case <-done:
		}
	}()
	e = s.ServeTLS(&previewListener{Listener: l, slots: make(chan struct{}, 16)}, "", "")
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

type previewListener struct {
	net.Listener
	slots chan struct{}
}

func (l *previewListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			_ = c.Close()
		}
	}
}

// ServeCatalogTLSPreview accepts one operator-selected staging action only.
// No request can supply a path, command, application or deployment argument.
func ServeCatalogTLSPreview(ctx context.Context, certPath, keyPath, caPath, clientPin, grantPin string, port int, ready func(string) error, execute func(context.Context) (json.RawMessage, error)) error {
	if ctx == nil || os.Geteuid() == 0 || port < 0 || port > 65535 || port > 0 && port < 1024 || ready == nil || execute == nil {
		return errors.New("nonroot loopback grant required")
	}
	if len(grantPin) != 71 || !strings.HasPrefix(grantPin, "sha256:") {
		return errors.New("exact grant pin required")
	}
	cert, e := previewCredential(certPath)
	if e != nil {
		return e
	}
	key, e := previewCredential(keyPath)
	if e != nil {
		return e
	}
	ca, e := previewCredential(caPath)
	if e != nil {
		return e
	}
	conf, e := previewTLS(cert, key, ca, clientPin)
	if e != nil {
		return e
	}
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		return e
	}
	defer l.Close()
	host := l.Addr().String()
	bounded, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Host != host || r.Method != "POST" || r.URL.Path != "/v1/catalog-operation" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Origin") != "" || len(r.Header.Values("X-GoreeCloud-Grant")) != 1 || r.Header.Get("X-GoreeCloud-Grant") != grantPin {
			http.Error(w, "operation refused", 403)
			return
		}
		// Independent of HTTP disconnect; service cancellation still stops the
		// bounded operation and requires review of the durable intent.
		op, stop := context.WithTimeout(bounded, 90*time.Second)
		defer stop()
		raw, err := execute(op)
		if err != nil {
			http.Error(w, "operation refused or incomplete; review private evidence", 409)
			return
		}
		if len(raw) > 1024 || !json.Valid(raw) {
			http.Error(w, "result uncertain", 503)
			return
		}
		_, _ = w.Write(raw)
	})
	s := &http.Server{Handler: handler, TLSConfig: conf, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	s.SetKeepAlivesEnabled(false)
	if e = ready(host); e != nil {
		return e
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-bounded.Done():
			_ = l.Close()
		case <-done:
		}
	}()
	e = s.ServeTLS(&previewListener{Listener: l, slots: make(chan struct{}, 4)}, "", "")
	close(done)
	cancel()
	stop, finish := context.WithTimeout(context.Background(), 95*time.Second)
	defer finish()
	if err := s.Shutdown(stop); err != nil {
		_ = s.Close()
		return errors.New("catalog service shutdown uncertain; review durable evidence")
	}
	if errors.Is(e, net.ErrClosed) || errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
