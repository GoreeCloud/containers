// Package registry downloads images over the internet, as the person who asks
// and not as the engine. It only follows encrypted links to public addresses,
// so neither a registry nor an image can point it at this computer, the home
// network or a cloud provider's data service. It never sends a login.
package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/containerd/callscreen"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	remoteerrors "github.com/containerd/containerd/v2/core/remotes/errors"
	"github.com/containerd/errdefs"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	// MaxManifest is the most a list of parts may weigh.
	MaxManifest = 4 << 20
	maxAnswer   = 2 * MaxManifest // any answer that is not a part itself
	lookupLimit = 2 * time.Minute
)

var (
	nameRE = regexp.MustCompile(`^([a-z0-9-]+(?:\.[a-z0-9-]+)*(?::[0-9]{1,5})?)/` + // registry
		`([a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*)` + // image
		`(?::([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(sha256:[a-f0-9]{64}))?$`)

	// ErrNoDigest means that a name does not say which content it stands for.
	ErrNoDigest = errors.New("the name has no digest")
)

// Name is an image name in full.
type Name struct {
	Registry, Path, Tag, Digest string
}

// Parse takes names that say which registry they mean. Guessing one would let
// somebody else's image answer to a familiar name.
func Parse(s string) (Name, error) {
	m := nameRE.FindStringSubmatch(s)
	if m == nil || len(s) > 255 || (!strings.ContainsAny(m[1], ".:") && m[1] != "localhost") {
		return Name{}, fmt.Errorf("%q does not name a registry and an image; an example is docker.io/library/alpine:3", s)
	}
	n := Name{m[1], m[2], m[3], m[4]}
	if n.Registry == "docker.io" && !strings.Contains(n.Path, "/") {
		return Name{}, fmt.Errorf("Docker Hub calls this image docker.io/library/%s", strings.TrimPrefix(s, "docker.io/"))
	}
	if n.Tag == "" && n.Digest == "" {
		return Name{}, fmt.Errorf("%s needs a tag or a digest", s)
	}
	return n, nil
}

// Source reads from public registries.
type Source struct {
	lookup, parts remotes.Resolver
	stall         time.Duration
	got           atomic.Int64
}

// New makes a source that reaches public addresses only.
func New() (*Source, error) {
	policy, err := callscreen.New(callscreen.WithDialer(&net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}))
	if err != nil {
		return nil, err
	}
	return newSource(policy, nil, time.Minute)
}

// transport takes no proxy from the environment: a proxy would connect in our
// place, and the address could no longer be checked.
func transport(roots *x509.CertPool, stall time.Duration) *http.Transport {
	return &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: stall,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func newSource(policy *callscreen.Policy, roots *x509.CertPool, stall time.Duration) (*Source, error) {
	screened, err := policy.Wrap(transport(roots, stall))
	if err != nil {
		return nil, err
	}
	s := &Source{stall: stall}
	small := &http.Client{Transport: guard{s, screened, maxAnswer}}
	large := &http.Client{Transport: guard{s, screened, 0}}
	auth := docker.NewDockerAuthorizer(docker.WithAuthClient(small))
	resolver := func(c *http.Client) remotes.Resolver {
		return docker.NewResolver(docker.ResolverOptions{
			Hosts:               docker.ConfigureDefaultRegistries(docker.WithClient(c), docker.WithAuthorizer(auth)),
			DescriptorURLClient: c,
			Headers:             http.Header{"User-Agent": {"gccontainers"}},
		})
	}
	s.lookup, s.parts = resolver(small), resolver(large)
	return s, nil
}

// Received is how many bytes have arrived so far.
func (s *Source) Received() int64 { return s.got.Load() }

// Find asks the registry what a name stands for. With a digest in the name,
// the digest decides and the tag is only a note.
func (s *Source) Find(ctx context.Context, n Name) (ocispec.Descriptor, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupLimit)
	defer cancel()
	ref := n.Registry + "/" + n.Path
	if n.Digest != "" {
		ref += "@" + n.Digest
	} else {
		ref += ":" + n.Tag
	}
	_, d, err := s.lookup.Resolve(ctx, ref)
	if err != nil {
		return d, explain(n, err)
	}
	if d.Size > MaxManifest {
		return d, fmt.Errorf("%s: the registry's list of parts is too large", n.Registry)
	}
	return d, nil
}

// Fetcher downloads the parts of one image.
func (s *Source) Fetcher(ctx context.Context, n Name) (remotes.Fetcher, error) {
	return s.parts.Fetcher(ctx, n.Registry+"/"+n.Path+"@"+n.Digest)
}

// Explain turns a download's error into something a person can act on.
func Explain(n Name, err error) error { return explain(n, err) }

func explain(n Name, err error) error {
	say := func(format string, a ...any) error {
		return fmt.Errorf("%s: %s", n.Registry, fmt.Sprintf(format, a...))
	}
	var denied *callscreen.Denial
	var answer remoteerrors.ErrUnexpectedStatus
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case err == nil || errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &denied) && denied.Reason == callscreen.ReasonScheme:
		return say("it leads to a link that is not encrypted, which is refused")
	case errors.As(err, &denied):
		return say("it leads to an address that is not public (%s), which is refused", denied.Class)
	case errors.Is(err, errStalled) || errors.Is(err, context.DeadlineExceeded):
		return say("nothing arrived for too long; try again")
	case errors.As(err, &cert):
		return say("it could not prove who it is: %v", cert.Err)
	case errors.As(err, &dns):
		return say("this registry could not be found; check the name and your connection")
	case errors.Is(err, errTooLarge):
		return say("the registry's answer is too large")
	case errors.As(err, &answer) && answer.StatusCode == http.StatusTooManyRequests:
		return say("too many downloads from this connection for now; try again later")
	case errors.Is(err, docker.ErrInvalidAuthorization),
		errors.As(err, &answer) && (answer.StatusCode == http.StatusUnauthorized || answer.StatusCode == http.StatusForbidden):
		return say("%s does not exist or needs a login, which is not supported yet", n.Path)
	case errors.As(err, &answer):
		return say("the registry answered %q", answer.Status)
	case errdefs.IsFailedPrecondition(err):
		return say("a part arrived damaged or changed, so it was refused; try again")
	case errdefs.IsNotFound(err):
		return say("it does not have %s in this version", n.Path)
	}
	return say("%v", err)
}

var (
	errStalled  = errors.New("nothing arrived for too long")
	errTooLarge = errors.New("the answer is too large")
)

// guard counts what arrives, and ends answers that stop or never end.
type guard struct {
	s    *Source
	next http.RoundTripper
	most int64 // 0: the caller knows the size
}

func (g guard) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(r.Context())
	resp, err := g.next.RoundTrip(r.WithContext(ctx))
	if err != nil {
		cancel(nil)
		return nil, err
	}
	b := &body{ReadCloser: resp.Body, g: g, ctx: ctx, cancel: cancel}
	b.timer = time.AfterFunc(g.s.stall, func() { cancel(errStalled) })
	b.timer.Stop()
	resp.Body = b
	return resp, nil
}

type body struct {
	io.ReadCloser
	g      guard
	ctx    context.Context
	cancel context.CancelCauseFunc
	timer  *time.Timer
	read   int64
}

func (b *body) Read(p []byte) (int, error) {
	// Past the limit nothing more is handed over: some readers go on for as
	// long as data comes along with an error.
	if b.g.most > 0 && b.read >= b.g.most {
		return 0, errTooLarge
	}
	b.timer.Reset(b.g.s.stall)
	n, err := b.ReadCloser.Read(p)
	b.timer.Stop()
	b.g.s.got.Add(int64(n))
	b.read += int64(n)
	if err != nil && err != io.EOF && errors.Is(context.Cause(b.ctx), errStalled) {
		err = errStalled
	}
	return n, err
}

func (b *body) Close() error {
	b.timer.Stop()
	err := b.ReadCloser.Close()
	b.cancel(nil)
	return err
}
