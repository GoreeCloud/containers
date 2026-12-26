package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/archive"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/containers/registry"
	"github.com/GoreeCloud/containers/workload"
)

const (
	unpackLimit = 30 * time.Minute // checking and unpacking one image
	spareSpace  = 1 << 30          // left free on the disk after a download
	maxParts    = 1000             // parts in one image
	atOnce      = 3                // parts downloaded at the same time
)

// Image is one image that is kept.
type Image struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Images lists the images by name.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	list, err := c.c.ImageService().List(ctx)
	if err != nil {
		return nil, err
	}
	out := []Image{}
	for _, i := range list {
		out = append(out, Image{i.Name, i.Target.Digest.String()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// missing says how to get an image that is not there.
func missing(name string) string {
	switch n, err := registry.Parse(name); {
	case err != nil || n.Registry == "localhost":
		return "not here yet; run: gccontainers image import ARCHIVE"
	case n.Digest == "":
		return "not here yet, and the name has no digest; to see which one it needs, run: gccontainers image pull " + name
	}
	return "not here yet; run: gccontainers image pull " + name
}

// Import reads an OCI or Docker image archive. A name is only pointed at the
// new image once all of it has been checked and unpacked, so a damaged archive
// cannot harm an image that is already there.
func (c *Client) Import(ctx context.Context, r io.Reader) ([]Image, error) {
	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(ctx, Namespace), unpackLimit)
	defer cancel()
	// The lease keeps the engine from cleaning up content that has no name yet.
	ctx, done, err := c.c.WithLease(ctx)
	if err != nil {
		return nil, err
	}
	defer done(context.WithoutCancel(ctx))

	store := c.c.ContentStore()
	desc, err := archive.ImportIndex(ctx, store, r)
	if err != nil {
		return nil, fmt.Errorf("the archive could not be read: %w", err)
	}
	b, err := content.ReadBlob(ctx, store, desc)
	if err != nil {
		return nil, fmt.Errorf("the archive could not be read: %w", err)
	}
	var index ocispec.Index
	if err := json.Unmarshal(b, &index); err != nil {
		return nil, fmt.Errorf("the archive could not be read: %w", err)
	}

	var ready []images.Image
	for _, m := range index.Manifests {
		name := m.Annotations[images.AnnotationImageName]
		if name == "" {
			name = m.Annotations[ocispec.AnnotationRefName]
		}
		if name == "" {
			continue
		}
		if !workload.ValidImage(name) {
			return nil, fmt.Errorf("the archive uses %q as an image name, which cannot be used", name)
		}
		img := images.Image{Name: name, Target: m}
		if err := c.unpack(ctx, img); err != nil {
			return nil, err
		}
		ready = append(ready, img)
	}
	if len(ready) == 0 {
		return nil, errors.New("the archive does not name its image")
	}
	out := []Image{}
	for _, img := range ready {
		if err := c.name(ctx, img); err != nil {
			return nil, err
		}
		out = append(out, Image{img.Name, img.Target.Digest.String()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// parts walks through an image's parts for this kind of computer. Of several
// versions that would run here, only the best counts. The labels tie each part
// to its parent, so all of it is kept.
func parts(store content.Store) images.HandlerFunc {
	here := platforms.Default()
	all := images.SetChildrenLabels(store, images.ChildrenHandler(store))
	return images.LimitManifests(images.FilterPlatforms(all, here), here, 1)
}

// unpack checks that all of an image is there and undamaged, and unpacks it.
func (c *Client) unpack(ctx context.Context, img images.Image) error {
	// A digest in a name is a promise about the content behind it.
	if _, digest, ok := strings.Cut(img.Name, "@"); ok && digest != img.Target.Digest.String() {
		return fmt.Errorf("%s names one digest, but its content has another", img.Name)
	}
	if err := images.WalkNotEmpty(ctx, parts(c.c.ContentStore()), img.Target); err != nil {
		return fmt.Errorf("%s is damaged, incomplete or not for this computer: %w", img.Name, err)
	}
	if err := containerd.NewImageWithPlatform(c.c, img, platforms.Default()).Unpack(ctx, snapshotter); err != nil {
		return fmt.Errorf("%s is damaged or incomplete: %w", img.Name, err)
	}
	return nil
}

// name points a name at an image that has been unpacked.
func (c *Client) name(ctx context.Context, img images.Image) error {
	_, err := c.c.ImageService().Update(ctx, img, "target")
	if errdefs.IsNotFound(err) {
		_, err = c.c.ImageService().Create(ctx, img)
	}
	return err
}

// Pulled is an image and whether it had to be downloaded.
type Pulled struct {
	Image
	Changed bool  `json:"changed"`
	Bytes   int64 `json:"downloadedBytes"`
}

// Progress is how far a download is. Total is 0 until it is known.
type Progress struct {
	Parts       int
	Done, Total int64
}

// Origin is where images come from.
type Origin interface {
	Find(context.Context, registry.Name) (ocispec.Descriptor, error)
	Fetcher(context.Context, registry.Name) (remotes.Fetcher, error)
	Received() int64
}

// Pull downloads the image that a name with a digest stands for. The name is
// only given once all of it has been checked and unpacked. This client makes
// the connection; the engine itself has no way to reach the internet.
func (c *Client) Pull(ctx context.Context, from Origin, name string, say func(Progress)) (Pulled, error) {
	n, err := registry.Parse(name)
	if err != nil {
		return Pulled{}, err
	}
	if n.Digest == "" {
		d, err := from.Find(ctx, n)
		if err != nil {
			return Pulled{}, err
		}
		return Pulled{}, fmt.Errorf("%w, so it could stand for something else tomorrow. To get what it stands for now, use this name here and in the container's description:\n  %s@%s", registry.ErrNoDigest, name, d.Digest)
	}
	out := Pulled{Image: Image{name, n.Digest}}
	ctx = namespaces.WithNamespace(ctx, Namespace)
	// The lease keeps the engine from cleaning up content that has no name yet.
	ctx, done, err := c.c.WithLease(ctx)
	if err != nil {
		return out, err
	}
	defer done(context.WithoutCancel(ctx))

	if old, err := c.c.ImageService().Get(ctx, name); err == nil && c.unpackWithin(ctx, old) == nil {
		return out, nil // all of it is here
	} else if err != nil && !errdefs.IsNotFound(err) {
		return out, err
	}
	target, err := from.Find(ctx, n)
	if err != nil {
		return out, err
	}
	fetcher, err := from.Fetcher(ctx, n)
	if err != nil {
		return out, err
	}
	if err := download(ctx, c.c.ContentStore(), c.host.Data, from.Received, fetcher, target, say); err != nil {
		return out, registry.Explain(n, err)
	}
	img := images.Image{Name: name, Target: target}
	if err := c.unpackWithin(ctx, img); err != nil {
		return out, err
	}
	if err := c.name(ctx, img); err != nil {
		return out, err
	}
	out.Changed, out.Bytes = true, from.Received()
	return out, nil
}

func (c *Client) unpackWithin(ctx context.Context, img images.Image) error {
	ctx, cancel := context.WithTimeout(ctx, unpackLimit)
	defer cancel()
	return c.unpack(ctx, img)
}

// download first reads the lists of parts, which are small, and then the parts
// themselves if there is room for them. Every part is stored under its digest
// and refused if it does not match.
func download(ctx context.Context, store content.Store, dir string, received func() int64, fetcher remotes.Fetcher, target ocispec.Descriptor, say func(Progress)) error {
	fetch := remotes.FetchHandler(store, fetcher)
	children := parts(store)
	var blobs []ocispec.Descriptor
	seen, total := 0, int64(0)
	err := images.Walk(ctx, images.HandlerFunc(func(ctx context.Context, d ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		if seen++; seen > maxParts {
			return nil, errors.New("the image has too many parts")
		}
		if !images.IsManifestType(d.MediaType) && !images.IsIndexType(d.MediaType) {
			if d.Size < 0 || total+d.Size < total {
				return nil, errors.New("the image's list of parts makes no sense")
			}
			if !slices.ContainsFunc(blobs, func(b ocispec.Descriptor) bool { return b.Digest == d.Digest }) {
				if _, err := store.Info(ctx, d.Digest); errdefs.IsNotFound(err) {
					total += d.Size
				}
				blobs = append(blobs, d)
			}
			return nil, images.ErrSkipDesc
		}
		if d.Size > registry.MaxManifest {
			return nil, errors.New("the image's list of parts is too large")
		}
		if _, err := fetch(ctx, d); err != nil {
			return nil, err
		}
		next, err := children(ctx, d)
		if errdefs.IsNotFound(err) {
			err = errors.New("the image has no version for this kind of computer")
		}
		return next, err
	}), target)
	if err != nil {
		return err
	}
	if len(blobs) == 0 {
		return errors.New("the image has no version for this kind of computer")
	}
	if err := room(dir, total); err != nil {
		return err
	}

	start := received()
	stop := make(chan struct{})
	var telling sync.WaitGroup
	telling.Go(func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			say(Progress{len(blobs), min(received()-start, total), total})
			select {
			case <-tick.C:
			case <-stop:
				return
			}
		}
	})
	err = images.Dispatch(ctx, fetch, semaphore.NewWeighted(atOnce), blobs...)
	close(stop)
	telling.Wait()
	return err
}

// room refuses a download that would fill the disk. Unpacked, an image takes
// more than this, so it is a floor and not a promise.
func room(dir string, size int64) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return err
	}
	if free := int64(st.Bavail) * st.Bsize; size > free-spareSpace {
		return fmt.Errorf("not enough free disk space: the download is %d MiB and %d MiB are free, of which 1024 MiB stay free", size>>20, free>>20)
	}
	return nil
}

// RemoveImage deletes an image that no container uses, together with the
// files that no other image shares.
func (c *Client) RemoveImage(ctx context.Context, name string) (bool, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	list, err := c.c.ContainerService().List(ctx)
	if err != nil {
		return false, err
	}
	var users []string
	for _, x := range list {
		if x.Image == name {
			users = append(users, x.ID)
		}
	}
	if len(users) > 0 {
		sort.Strings(users)
		return false, fmt.Errorf("the image is used by %s; remove that first", strings.Join(users, ", "))
	}
	err = c.c.ImageService().Delete(ctx, name, images.SynchronousDelete())
	if errdefs.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}
