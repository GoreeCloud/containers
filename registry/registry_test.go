package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/containerd/callscreen"
	"github.com/containerd/log"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestMain(m *testing.M) {
	log.L.Logger.SetOutput(io.Discard) // the library's own messages
	os.Exit(m.Run())
}

func TestParse(t *testing.T) {
	sum := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]Name{
		"docker.io/library/alpine:3":      {"docker.io", "library/alpine", "3", ""},
		"docker.io/library/alpine@" + sum: {"docker.io", "library/alpine", "", sum},
		"quay.io/a/b_c/d-e:v1.2@" + sum:   {"quay.io", "a/b_c/d-e", "v1.2", sum},
		"registry.example:5000/x:y":       {"registry.example:5000", "x", "y", ""},
	} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for in, say := range map[string]string{
		"alpine": "registry", "alpine:3": "registry", "library/alpine:3": "registry",
		"docker.io/alpine:3": "docker.io/library/alpine:3", "docker.io/library/alpine": "tag or a digest",
		"https://docker.io/library/alpine:3": "registry", "someone@docker.io/library/alpine:3": "registry",
		"docker.io/library/../alpine:3": "registry", "docker.io/Library/alpine:3": "registry", "docker.io//alpine:3": "registry",
		"docker.io/library/alpine@sha256:abc": "registry", "docker.io/library/alpine:3?x=y": "registry", "docker.io/library/alpine:3\n": "registry",
		"docker.io/library/alpine@sha512:" + strings.Repeat("a", 128): "registry", "": "registry",
	} {
		if n, err := Parse(in); err == nil || !strings.Contains(err.Error(), say) {
			t.Errorf("%q: %+v %v", in, n, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("docker.io/library/alpine:3")
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := Parse(s); err == nil {
			again := n.Registry + "/" + n.Path
			if n.Tag != "" {
				again += ":" + n.Tag
			}
			if n.Digest != "" {
				again += "@" + n.Digest
			}
			if again != s {
				t.Fatalf("%q became %q", s, again)
			}
		}
	})
}

// fake is a registry on this computer.
type fake struct {
	*httptest.Server
	parts map[string][]byte
	pre   func(w http.ResponseWriter, r *http.Request) bool // true: handled
}

func newFake(t *testing.T) *fake {
	f := &fake{parts: map[string][]byte{}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.pre != nil && f.pre(w, r) {
			return
		}
		b, ok := f.parts[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		}
		w.Header().Set("Docker-Content-Digest", sum(b))
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	}))
	t.Cleanup(f.Close)
	return f
}

func sum(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func digestOf(b []byte) digest.Digest { return digest.FromBytes(b) }

func (f *fake) add(b []byte) string { f.parts[sum(b)] = b; return sum(b) }

// source is screened like the real one. Only with open set may it also reach
// 127.0.0.1, where the fake registry is.
func source(t *testing.T, f *fake, open bool, stall time.Duration) *Source {
	t.Helper()
	opts := []callscreen.Option{callscreen.WithDialer(&net.Dialer{Timeout: time.Second})}
	if open {
		opts = append(opts, callscreen.WithTarget("https://127.0.0.1"))
	}
	policy, err := callscreen.New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.Certificate())
	s, err := newSource(policy, roots, stall)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fake) name(digest string) Name {
	return Name{Registry: strings.TrimPrefix(f.URL, "https://"), Path: "app", Digest: digest}
}

func get(s *Source, n Name, d ocispec.Descriptor) ([]byte, error) {
	ctx := context.Background()
	fetcher, err := s.Fetcher(ctx, n)
	if err != nil {
		return nil, err
	}
	r, err := fetcher.Fetch(ctx, d)
	if err != nil {
		return nil, Explain(n, err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	return b, Explain(n, err)
}

func refused(t *testing.T, err error, say string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), say) {
		t.Errorf("got %v, want %q", err, say)
	}
}

func TestDownload(t *testing.T) {
	f := newFake(t)
	want := f.add([]byte(`{"schemaVersion":2}`))
	blob := bytes.Repeat([]byte("x"), 1<<20)
	part := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Size: int64(len(blob)), Digest: digestOf(blob)}
	f.add(blob)
	s := source(t, f, true, time.Second)
	d, err := s.Find(context.Background(), f.name(want))
	if err != nil || d.Digest.String() != want || d.Size != 19 {
		t.Fatal(d, err)
	}
	b, err := get(s, f.name(want), part)
	if err != nil || !bytes.Equal(b, blob) {
		t.Fatal(len(b), err)
	}
	if s.Received() < 1<<20 {
		t.Error("nothing was counted", s.Received())
	}
	_, err = s.Find(context.Background(), f.name(digestOf([]byte("other")).String()))
	refused(t, err, "does not have app in this version")
}

// The registry itself, a redirect, a login service and a link inside an image
// must all fail to lead to this computer.
func TestPrivateAddressesAreRefused(t *testing.T) {
	inside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("reached this computer: %s", r.URL)
	}))
	defer inside.Close()
	f := newFake(t)
	want := f.add([]byte(`{}`))
	ctx := context.Background()
	for _, host := range []string{
		strings.TrimPrefix(inside.URL, "https://"), "localhost:" + inside.URL[strings.LastIndex(inside.URL, ":")+1:],
		"10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "169.254.169.254", "0.0.0.0", "192.0.2.1",
	} {
		_, err := source(t, f, false, time.Second).Find(ctx, Name{host, "app", "", want})
		refused(t, err, "not public")
	}

	// This computer may have no IPv6, so these are only looked at.
	for _, a := range []string{"::1", "fd00::1", "fe80::1", "::ffff:192.168.1.1", "64:ff9b::a00:1", "2002:a00:1::1"} {
		if callscreen.Classify(netip.MustParseAddr(a)) == callscreen.ClassPublic {
			t.Errorf("%s counts as public", a)
		}
	}

	// From here on the registry on 127.0.0.1 is allowed, and nothing else is.
	for _, target := range []string{"https://10.0.0.1/x", "https://169.254.169.254/latest/meta-data", "https://[::ffff:10.0.0.1]/x"} {
		f.pre = func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return true
		}
		_, err := source(t, f, true, time.Second).Find(ctx, f.name(want))
		refused(t, err, "not public")
		_, err = get(source(t, f, true, time.Second), f.name(want), ocispec.Descriptor{Size: 5, Digest: digestOf([]byte("a"))})
		refused(t, err, "not public")
	}
	f.pre = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://10.0.0.1/token",service="x"`)
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	_, err := source(t, f, true, time.Second).Find(ctx, f.name(want))
	refused(t, err, "not public")

	f.pre = nil
	_, err = get(source(t, f, true, time.Second), f.name(want), ocispec.Descriptor{Size: 5, Digest: digestOf([]byte("a")), URLs: []string{"https://10.0.0.1/layer", "file:///etc/passwd"}})
	refused(t, err, "does not have")
}

func TestOnlyEncryptedLinks(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("an unencrypted request arrived") }))
	defer plain.Close()
	f := newFake(t)
	want := f.add([]byte(`{}`))
	f.pre = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, plain.URL, http.StatusFound)
		return true
	}
	_, err := source(t, f, true, time.Second).Find(context.Background(), f.name(want))
	refused(t, err, "not encrypted")

	f.pre = nil
	s := source(t, f, true, time.Second)
	n := f.name(want)
	n.Registry = strings.Replace(n.Registry, "127.0.0.1", "localhost", 1)
	_, err = s.Find(context.Background(), n) // the certificate is for other names
	refused(t, err, "could not prove who it is")
}

func TestNoProxy(t *testing.T) {
	if transport(nil, time.Second).Proxy != nil {
		t.Error("a proxy would connect to addresses that were never checked")
	}
}

func TestBadAnswers(t *testing.T) {
	f := newFake(t)
	ctx := context.Background()
	want := f.add([]byte(`{}`))
	endless := func(w http.ResponseWriter, r *http.Request) {
		b := bytes.Repeat([]byte(" "), 1<<16)
		for r.Context().Err() == nil {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	}
	for say, pre := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"too many downloads": func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(429); return true },
		"needs a login":      func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(403); return true },
		"answer is too large": func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodGet {
				endless(w, r)
			}
			return true
		},
	} {
		f.pre = pre
		start := time.Now()
		_, err := source(t, f, true, time.Second).Find(ctx, f.name(want))
		refused(t, err, say)
		if time.Since(start) > 10*time.Second {
			t.Errorf("%s took %v", say, time.Since(start))
		}
	}
	f.pre = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			endless(w, r)
			return true
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="x"`, f.URL))
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	_, err := source(t, f, true, time.Second).Find(ctx, f.name(want))
	refused(t, err, "answer is too large")

	// A part that never ends stops at the size that its image promised.
	f.pre = func(w http.ResponseWriter, r *http.Request) bool { endless(w, r); return true }
	b, err := get(source(t, f, true, time.Second), f.name(want), ocispec.Descriptor{Size: 1000, Digest: digestOf([]byte("a"))})
	refused(t, err, "damaged or changed")
	if len(b) > 1000 {
		t.Error(len(b))
	}

	// A part that stops arriving does not keep anyone waiting for ever.
	f.pre = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("start"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return true
	}
	start := time.Now()
	_, err = get(source(t, f, true, 200*time.Millisecond), f.name(want), ocispec.Descriptor{Size: 1000, Digest: digestOf([]byte("a"))})
	refused(t, err, "nothing arrived for too long")
	if time.Since(start) > 5*time.Second {
		t.Error("waited", time.Since(start))
	}
}
