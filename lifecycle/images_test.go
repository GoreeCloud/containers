package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestMain(m *testing.M) {
	log.L.Logger.SetOutput(io.Discard) // the library's own messages
	os.Exit(m.Run())
}

// labels is the part of the engine's store that remembers labels.
type labels struct {
	sync.Mutex
	of map[digest.Digest]map[string]string
}

func (l *labels) Get(d digest.Digest) (map[string]string, error) {
	l.Lock()
	defer l.Unlock()
	return maps.Clone(l.of[d]), nil
}

func (l *labels) Set(d digest.Digest, m map[string]string) error {
	l.Lock()
	defer l.Unlock()
	l.of[d] = maps.Clone(m)
	return nil
}

func (l *labels) Update(d digest.Digest, m map[string]string) (map[string]string, error) {
	l.Lock()
	defer l.Unlock()
	if l.of[d] == nil {
		l.of[d] = map[string]string{}
	}
	maps.Copy(l.of[d], m)
	return maps.Clone(l.of[d]), nil
}

// shop hands out what it holds, and may hold something else than it says.
type shop struct {
	sync.Mutex
	has   map[digest.Digest][]byte
	asked []digest.Digest
}

func (s *shop) add(kind string, b []byte) ocispec.Descriptor {
	d := ocispec.Descriptor{MediaType: kind, Digest: digest.FromBytes(b), Size: int64(len(b))}
	s.has[d.Digest] = b
	return d
}

func (s *shop) json(kind string, v any) ocispec.Descriptor {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return s.add(kind, b)
}

func (s *shop) Fetch(_ context.Context, d ocispec.Descriptor) (io.ReadCloser, error) {
	s.Lock()
	defer s.Unlock()
	s.asked = append(s.asked, d.Digest)
	b, ok := s.has[d.Digest]
	if !ok {
		return nil, errdefs.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (s *shop) image(p ocispec.Platform, layers ...ocispec.Descriptor) ocispec.Descriptor {
	d := s.json(ocispec.MediaTypeImageManifest, ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    s.json(ocispec.MediaTypeImageConfig, ocispec.Image{Platform: p}),
		Layers:    layers,
	})
	d.Platform = &p
	return d
}

func newShop(t *testing.T) (*shop, func(ocispec.Descriptor) error, content.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := local.NewLabeledStore(dir, &labels{of: map[digest.Digest]map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	s := &shop{has: map[digest.Digest][]byte{}}
	return s, func(d ocispec.Descriptor) error {
		return download(context.Background(), store, dir, func() int64 { return 0 }, s, d, func(Progress) {})
	}, store
}

func TestDownloadTakesOnlyThisComputersPart(t *testing.T) {
	s, download, store := newShop(t)
	here, other := platforms.DefaultSpec(), ocispec.Platform{OS: "linux", Architecture: "s390x"}
	older := ocispec.Platform{OS: "linux", Architecture: "386"} // amd64 can run it too, but needs only one
	mine, theirs := s.add(ocispec.MediaTypeImageLayer, []byte("mine")), s.add(ocispec.MediaTypeImageLayer, []byte("theirs"))
	index := s.json(ocispec.MediaTypeImageIndex, ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{s.image(other, theirs), s.image(older, theirs), s.image(here, mine, mine)}})
	if err := download(index); err != nil {
		t.Fatal(err)
	}
	if b, err := content.ReadBlob(context.Background(), store, mine); err != nil || string(b) != "mine" {
		t.Error(string(b), err)
	}
	if _, err := store.Info(context.Background(), theirs.Digest); !errdefs.IsNotFound(err) {
		t.Error("another computer's part was downloaded")
	}
	if len(s.asked) != 4 { // index, manifest, settings, layer
		t.Error("asked for", len(s.asked))
	}
	s.asked = nil
	if err := download(index); err != nil || len(s.asked) != 0 {
		t.Error("asked again for what is here:", len(s.asked), err)
	}

	only := s.json(ocispec.MediaTypeImageIndex, ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{s.image(other, theirs)}})
	if err := download(only); err == nil || !strings.Contains(err.Error(), "this kind of computer") {
		t.Error("an image for other computers:", err)
	}
}

func TestDownloadRefusesWhatDoesNotFit(t *testing.T) {
	here := platforms.DefaultSpec()
	layer := []byte("a layer")
	for name, c := range map[string]struct {
		say   string
		asked int // parts asked for before it gives up
		make  func(*shop) ocispec.Descriptor
	}{
		"another content": {"digest", 0, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			s.has[d.Digest] = []byte("A layer")
			return s.image(here, d)
		}},
		"another manifest": {"digest", 1, func(s *shop) ocispec.Descriptor {
			d := s.image(here, s.add(ocispec.MediaTypeImageLayer, layer))
			s.has[d.Digest][5] ^= 1
			return d
		}},
		"longer than promised": {"", 0, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			s.has[d.Digest] = append(s.has[d.Digest], "and more"...)
			return s.image(here, d)
		}},
		"cut short": {"", 0, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			s.has[d.Digest] = layer[:3]
			return s.image(here, d)
		}},
		"missing": {"not found", 0, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			delete(s.has, d.Digest)
			return s.image(here, d)
		}},
		"too large for the disk": {"not enough free disk space", 1, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			d.Size = 1 << 60
			return s.image(here, d)
		}},
		"sizes that overflow": {"makes no sense", 1, func(s *shop) ocispec.Descriptor {
			a, b := s.add(ocispec.MediaTypeImageLayer, layer), s.add(ocispec.MediaTypeImageLayer, []byte("b"))
			a.Size, b.Size = math.MaxInt64-5, math.MaxInt64-5
			return s.image(here, a, b)
		}},
		"a negative size": {"makes no sense", 1, func(s *shop) ocispec.Descriptor {
			d := s.add(ocispec.MediaTypeImageLayer, layer)
			d.Size = -1
			return s.image(here, d)
		}},
		"a huge list": {"too large", 1, func(s *shop) ocispec.Descriptor {
			d := s.image(here)
			d.Size = 1 << 30
			return s.json(ocispec.MediaTypeImageIndex, ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{d}})
		}},
		"too many parts": {"too many parts", 1, func(s *shop) ocispec.Descriptor {
			var ls []ocispec.Descriptor
			for i := range maxParts + 1 {
				ls = append(ls, s.add(ocispec.MediaTypeImageLayer, fmt.Append(nil, i)))
			}
			return s.image(here, ls...)
		}},
	} {
		s, download, store := newShop(t)
		err := download(c.make(s))
		if err == nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: %v", name, err)
		}
		if c.asked > 0 && len(s.asked) != c.asked {
			t.Errorf("%s: asked for %d parts", name, len(s.asked))
		}
		if _, err := store.Info(context.Background(), digest.FromBytes(layer)); err == nil {
			t.Errorf("%s: a part that does not fit was kept", name)
		}
	}
}

func TestMissingImage(t *testing.T) {
	sum := "@sha256:" + strings.Repeat("a", 64)
	for name, want := range map[string]string{
		"localhost/app:v1": "image import", "app": "image import", "localhost/app" + sum: "image import",
		"docker.io/library/alpine" + sum: "run: gccontainers image pull docker.io/library/alpine" + sum,
		"docker.io/library/alpine:3":     "no digest",
	} {
		if got := missing(name); !strings.Contains(got, want) {
			t.Errorf("%s: %s", name, got)
		}
	}
}
