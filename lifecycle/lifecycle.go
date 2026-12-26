// Package lifecycle plans, runs, inspects, stops and removes containers
// through a containerd client. Everything it reports is read from the engine.
package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/archive"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"google.golang.org/grpc"

	"github.com/GoreeCloud/containers/logfile"
	"github.com/GoreeCloud/containers/network"
	"github.com/GoreeCloud/containers/volume"
	"github.com/GoreeCloud/containers/workload"
)

const (
	Namespace    = "gccontainers"
	labelManaged = "goreecloud.containers/managed"
	labelDigest  = "goreecloud.containers/digest"
	labelNetwork = "goreecloud.containers/network"
	labelPorts   = "goreecloud.containers/ports"
	managedValue = "v1"

	planSchema      = "goreecloud.containers.plan/v1alpha1"
	containerSchema = "goreecloud.containers.container/v1alpha1"
	snapshotter     = "overlayfs"
	stopGrace       = 10 * time.Second
	callLimit       = 2 * time.Minute
)

// ErrNotManaged protects containers that gccontainers did not create.
var ErrNotManaged = errors.New("this container was not created by gccontainers, so it is left alone")

// Volumes is where the files of volumes live.
type Volumes interface {
	Dir() string
	Source(name string) string
	List() ([]string, error)
	Read(name string) (volume.Meta, error)
	Owner(name string) (uint32, error)
	Create(ctx context.Context, name string, uid, gid uint32) error
	Remove(ctx context.Context, name string) error
	Backup(ctx context.Context, name string, w io.Writer) (volume.Summary, error)
	Restore(ctx context.Context, name string, r io.Reader) (volume.Summary, error)
}

// Host is what the engine's surroundings provide.
type Host struct {
	Log      func(name string) string // where a container's output goes
	Logger   string                   // the program that writes it
	Attacher string                   // the program that joins networks
	Ports    string                   // where the engine hears of containers
	Etc      string                   // where each container's settings files go
	Volumes  Volumes
}

// Client works with one private engine.
type Client struct {
	c       *containerd.Client
	host    Host
	log     func(name string) string
	volumes Volumes
}

// New wraps an already checked connection.
func New(conn *grpc.ClientConn, h Host) (*Client, error) {
	c, err := containerd.NewWithConn(conn, containerd.WithDefaultNamespace(Namespace), containerd.WithDefaultRuntime("io.containerd.runc.v2"))
	if err != nil {
		return nil, err
	}
	return &Client{c, h, h.Log, h.Volumes}, nil
}

func within(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(namespaces.WithNamespace(ctx, Namespace), callLimit)
}

// EngineVersion doubles as the check that the engine answers.
func (c *Client) EngineVersion(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(ctx, Namespace), 3*time.Second)
	defer cancel()
	v, err := c.c.Version(ctx)
	if err != nil {
		return "", err
	}
	return v.Version, nil
}

// Image is one imported image.
type Image struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Images lists imported images by name.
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

// Import reads an OCI or Docker image archive. A name is only pointed at the
// new image once all of it has been checked and unpacked, so a damaged archive
// cannot harm an image that is already there.
func (c *Client) Import(ctx context.Context, r io.Reader) ([]Image, error) {
	ctx, cancel := within(ctx)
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

	platform := platforms.Default()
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
		// The labels tie each part to its parent, so all of it is kept.
		parts := images.FilterPlatforms(images.SetChildrenLabels(store, images.ChildrenHandler(store)), platform)
		if err := images.WalkNotEmpty(ctx, parts, m); err != nil {
			return nil, fmt.Errorf("%s is damaged, incomplete or not for this computer: %w", name, err)
		}
		img := images.Image{Name: name, Target: m}
		if err := containerd.NewImageWithPlatform(c.c, img, platform).Unpack(ctx, snapshotter); err != nil {
			return nil, fmt.Errorf("%s is damaged or incomplete: %w", name, err)
		}
		ready = append(ready, img)
	}
	if len(ready) == 0 {
		return nil, errors.New("the archive does not name its image")
	}

	out := []Image{}
	for _, img := range ready {
		_, err := c.c.ImageService().Update(ctx, img, "target")
		if errdefs.IsNotFound(err) {
			_, err = c.c.ImageService().Create(ctx, img)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, Image{img.Name, img.Target.Digest.String()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Plan is what a run would do, worked out without doing it.
type Plan struct {
	Schema   string             `json:"schema"`
	Workload workload.Workload  `json:"workload"`
	Image    *Image             `json:"image,omitempty"`
	Digest   string             `json:"digest,omitempty"`
	Process  []string           `json:"process,omitempty"`
	User     string             `json:"user,omitempty"`
	Action   string             `json:"action"`
	Problems []workload.Problem `json:"problems"`
	Notes    []string           `json:"notes"`

	create  []string // volumes that do not exist yet
	address network.Address
	image   containerd.Image
	config  ocispec.ImageConfig
	uid     uint32
	gid     uint32
}

// Runnable reports whether nothing stands in the way.
func (p Plan) Runnable() bool { return len(p.Problems) == 0 }

// OfflinePlan covers what can be checked without an engine.
func OfflinePlan(w workload.Workload, problems []workload.Problem) Plan {
	p := Plan{Schema: planSchema, Workload: w, Problems: slices.Clone(problems), Action: "unknown", Notes: []string{
		"the engine is not running, so the image and any existing container were not checked",
	}}
	if p.Problems == nil {
		p.Problems = []workload.Problem{}
	}
	if !p.Runnable() {
		p.Action = "none"
	}
	return p
}

// Plan compares the description with the image and with what already exists.
func (c *Client) Plan(ctx context.Context, w workload.Workload, problems []workload.Problem) (Plan, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	return c.plan(ctx, w, problems)
}

func (c *Client) plan(ctx context.Context, w workload.Workload, problems []workload.Problem) (Plan, error) {
	p := OfflinePlan(w, problems)
	p.Notes = []string{}
	switch {
	case !w.Networked():
		p.Notes = append(p.Notes, "the container has no network")
	case workload.ValidName(w.Network):
		p.Notes = append(p.Notes, fmt.Sprintf("containers on network %s reach each other by name; the internet, this computer and other networks are out of reach", w.Network))
	}
	p.Action = "none"
	bad := func(field, reason string) {
		p.Problems = append(p.Problems, workload.Problem{Field: field, Reason: reason})
	}
	if w.Image == "" || !workload.ValidName(w.Name) {
		return p, nil // already reported as problems
	}
	img, err := c.c.GetImage(ctx, w.Image)
	if errdefs.IsNotFound(err) {
		bad("image", "not imported yet; run: gccontainers image import ARCHIVE")
		return p, nil
	} else if err != nil {
		return p, err
	}
	p.image = img
	p.Image = &Image{img.Name(), img.Target().Digest.String()}
	if err := c.resolve(ctx, &p, bad); err != nil {
		return p, err
	}
	p.Digest = w.Digest(p.Image.Digest)

	old, err := c.load(ctx, w.Name)
	switch {
	case errdefs.IsNotFound(err):
		p.Action = "create and start"
	case errors.Is(err, ErrNotManaged):
		bad("name", err.Error())
	case err != nil:
		return p, err
	case old.digest != p.Digest:
		bad("name", "a container with this name exists with different settings or a different image; remove it first")
	default:
		st, err := c.state(ctx, old.c)
		if err != nil {
			return p, err
		}
		if p.Action = "start again"; st.State == "running" {
			p.Action = "nothing; it is already running"
		} else if st.State == "paused" || st.State == "unknown" {
			bad("name", "the existing container is "+st.State)
		}
	}
	if err := c.planVolumes(ctx, &p, bad); err != nil {
		return p, err
	}
	planPorts(p, bad)
	for _, x := range w.Ports {
		if !x.Local() {
			p.Notes = append(p.Notes, fmt.Sprintf("port %d at %s can be used from other computers", x.Host, x.Address))
		}
	}
	if !p.Runnable() {
		p.Action = "none"
	}
	return p, nil
}

// resolve fills in what the image decides: the program, its user and folder.
func (c *Client) resolve(ctx context.Context, p *Plan, bad func(string, string)) error {
	desc, err := p.image.Config(ctx)
	if err != nil {
		return err
	}
	b, err := content.ReadBlob(ctx, c.c.ContentStore(), desc)
	if err != nil {
		return err
	}
	var img ocispec.Image
	if err := json.Unmarshal(b, &img); err != nil {
		return fmt.Errorf("read image settings: %w", err)
	}
	p.config = img.Config
	p.Process = process(p.Workload, img.Config)
	if len(p.Process) == 0 || p.Process[0] == "" {
		bad("command", "the image does not say what to run, so command is needed")
	}
	if p.User = p.Workload.User; p.User == "" {
		p.User = img.Config.User
	}
	if p.User == "" {
		p.User = "0:0"
	}
	if p.uid, p.gid, err = workload.ParseUser(p.User); err != nil {
		bad("user", fmt.Sprintf("the image asks for user %q; %v", p.User, err))
	}
	if p.uid == 0 {
		p.Notes = append(p.Notes, "root inside the container is your own account outside it, never the computer's root")
	}
	for _, path := range slices.Sorted(maps.Keys(img.Config.Volumes)) {
		if !slices.ContainsFunc(p.Workload.Volumes, func(v workload.Volume) bool { return v.Path == path }) {
			p.Notes = append(p.Notes, fmt.Sprintf("the image expects a volume at %s; without one, those files are lost when the container is removed", path))
		}
	}
	for _, port := range slices.Sorted(maps.Keys(img.Config.ExposedPorts)) {
		number, _, _ := strings.Cut(port, "/")
		if !slices.ContainsFunc(p.Workload.Ports, func(x workload.Port) bool { return strconv.Itoa(int(x.Container)) == number }) {
			p.Notes = append(p.Notes, fmt.Sprintf("the image offers port %s; this computer cannot reach it without ports", port))
		}
	}
	if !p.Workload.WritableRoot {
		p.Notes = append(p.Notes, "files are read-only except in /tmp, /run, /dev/shm and volumes; set writableRoot to change that")
	}
	return nil
}

// process follows the usual rule: a new command also drops the image's
// default arguments.
func process(w workload.Workload, c ocispec.ImageConfig) []string {
	command, args := w.Command, w.Args
	if len(command) == 0 {
		command = c.Entrypoint
		if args == nil {
			args = c.Cmd
		}
	}
	return append(slices.Clone(command), args...)
}

// Container is what the engine says about one container.
type Container struct {
	Schema   string          `json:"schema"`
	Name     string          `json:"name"`
	Image    string          `json:"image"`
	Digest   string          `json:"digest,omitempty"`
	Managed  bool            `json:"managed"`
	State    string          `json:"state"`
	PID      uint32          `json:"pid,omitempty"`
	ExitCode *uint32         `json:"exitCode,omitempty"`
	ExitedAt *time.Time      `json:"exitedAt,omitempty"`
	Created  time.Time       `json:"createdAt"`
	Log      string          `json:"log"`
	Network  string          `json:"network"`
	Address  string          `json:"address,omitempty"`
	Ports    []workload.Port `json:"ports"`
	Changed  bool            `json:"changed"`
}

type loaded struct {
	c      containerd.Container
	digest string
}

// load returns ErrNotManaged for anything gccontainers did not create.
func (c *Client) load(ctx context.Context, name string) (loaded, error) {
	x, err := c.c.LoadContainer(ctx, name)
	if err != nil {
		return loaded{}, err
	}
	l, err := x.Labels(ctx)
	if err != nil {
		return loaded{}, err
	}
	if l[labelManaged] != managedValue {
		return loaded{x, ""}, ErrNotManaged
	}
	return loaded{x, l[labelDigest]}, nil
}

func (c *Client) state(ctx context.Context, x containerd.Container) (Container, error) {
	info, err := x.Info(ctx)
	if err != nil {
		return Container{}, err
	}
	out := Container{
		Schema: containerSchema, Name: info.ID, Image: info.Image, Digest: info.Labels[labelDigest],
		Managed: info.Labels[labelManaged] == managedValue, Created: info.CreatedAt.UTC(), Log: c.log(info.ID),
	}
	out.Network, out.Address, out.Ports = "none", info.Labels[network.Annotation], []workload.Port{}
	if n := info.Labels[labelNetwork]; n != "" {
		out.Network = n
	}
	if s := info.Labels[labelPorts]; s != "" {
		if err := json.Unmarshal([]byte(s), &out.Ports); err != nil {
			return out, fmt.Errorf("read the ports of %s: %w", info.ID, err)
		}
	}
	t, err := x.Task(ctx, nil)
	if errdefs.IsNotFound(err) {
		out.State = "stopped" // no process, for example after a restart of the computer
		return out, nil
	} else if err != nil {
		return out, err
	}
	st, err := t.Status(ctx)
	if err != nil {
		return out, err
	}
	switch st.Status {
	case containerd.Running:
		out.State, out.PID = "running", t.Pid()
	case containerd.Created:
		out.State = "created"
	case containerd.Stopped:
		out.State = "stopped"
		code := st.ExitStatus
		at := st.ExitTime.UTC()
		out.ExitCode, out.ExitedAt = &code, &at
	case containerd.Paused, containerd.Pausing:
		out.State = "paused"
	default:
		out.State = "unknown"
	}
	return out, nil
}

// Inspect reads one container.
func (c *Client) Inspect(ctx context.Context, name string) (Container, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	x, err := c.c.LoadContainer(ctx, name)
	if errdefs.IsNotFound(err) {
		return Container{}, fmt.Errorf("there is no container named %s", name)
	} else if err != nil {
		return Container{}, err
	}
	return c.state(ctx, x)
}

// List reads every container by name.
func (c *Client) List(ctx context.Context) ([]Container, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	all, err := c.c.Containers(ctx)
	if err != nil {
		return nil, err
	}
	out := []Container{}
	for _, x := range all {
		s, err := c.state(ctx, x)
		if errdefs.IsNotFound(err) {
			continue // removed while we were looking
		} else if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Run makes the container described by w exist and run. Running it twice
// changes nothing the second time.
func (c *Client) Run(ctx context.Context, w workload.Workload, problems []workload.Problem) (Plan, Container, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	p, err := c.plan(ctx, w, problems)
	if err != nil || !p.Runnable() {
		return p, Container{}, err
	}
	old, err := c.load(ctx, w.Name)
	fresh := errdefs.IsNotFound(err)
	if err != nil && !fresh {
		return p, Container{}, err
	}
	x := old.c
	for _, name := range p.create {
		if err := c.volumes.Create(ctx, name, p.uid, p.gid); err != nil {
			return p, Container{}, fmt.Errorf("create volume %s: %w", name, err)
		}
	}
	if fresh {
		if x, err = c.create(ctx, p); err != nil {
			return p, Container{}, err
		}
	} else if s, err := c.state(ctx, x); err != nil || s.State == "running" {
		return p, s, err
	} else if err := discard(ctx, x); err != nil {
		return p, Container{}, err
	}
	if err := c.start(ctx, x, w.Ports); err != nil {
		// Leave nothing half made. The first error is the useful one.
		clean, done := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer done()
		err = errors.Join(err, discard(clean, x))
		if fresh {
			err = errors.Join(err, x.Delete(clean, containerd.WithSnapshotCleanup))
		}
		return p, Container{}, err
	}
	s, err := c.state(ctx, x)
	s.Changed = true
	return p, s, err
}

func (c *Client) create(ctx context.Context, p Plan) (containerd.Container, error) {
	labels := map[string]string{labelManaged: managedValue, labelDigest: p.Digest}
	if err := c.giveAddress(ctx, &p, labels); err != nil {
		return nil, err
	}
	s, err := spec(ctx, p, c.volumes.Source, c.etc(p.Workload.Name), c.host.Attacher)
	if err != nil {
		return nil, err
	}
	// A snapshot can be left behind if the engine died between two steps.
	if err := c.c.SnapshotService(snapshotter).Remove(ctx, p.Workload.Name); err != nil && !errdefs.IsNotFound(err) {
		return nil, err
	}
	return c.c.NewContainer(ctx, p.Workload.Name,
		containerd.WithImage(p.image),
		containerd.WithSnapshotter(snapshotter),
		containerd.WithNewSnapshot(p.Workload.Name, p.image),
		containerd.WithContainerLabels(labels),
		containerd.WithSpec(s),
	)
}

func (c *Client) start(ctx context.Context, x containerd.Container, ports []workload.Port) error {
	// Opened first, so that a port that is taken stops everything else.
	open, err := listen(ports)
	defer closeAll(open)
	if err != nil {
		return err
	}
	if err := c.writeEtc(ctx, x); err != nil {
		return err
	}
	log := c.log(x.ID())
	uri, err := cio.LogURIGenerator("binary-v2", c.host.Logger, map[string]string{"file": log})
	if err != nil {
		return err
	}
	t, err := x.NewTask(ctx, cio.LogURI(uri))
	if err != nil {
		return fmt.Errorf("prepare the container: %w", err)
	}
	if err := c.publish(ctx, x, t, ports, open); err != nil {
		return err
	}
	if err := t.Start(ctx); err != nil {
		return fmt.Errorf("start the program: %w", err)
	}
	return nil
}

// discard removes the remains of a process that has ended.
func discard(ctx context.Context, x containerd.Container) error {
	t, err := x.Task(ctx, nil)
	if errdefs.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	if st, err := t.Status(ctx); err == nil && st.Status == containerd.Created {
		_, err = t.Delete(ctx, containerd.WithProcessKill)
		return ignoreMissing(err)
	}
	_, err = t.Delete(ctx)
	return ignoreMissing(err)
}

func ignoreMissing(err error) error {
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// Stop asks the program to end, and ends it if it has not after ten seconds.
func (c *Client) Stop(ctx context.Context, name string) (Container, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	x, err := c.load(ctx, name)
	if errdefs.IsNotFound(err) {
		return Container{}, fmt.Errorf("there is no container named %s", name)
	} else if err != nil {
		return Container{}, err
	}
	s, err := c.state(ctx, x.c)
	if err != nil || s.State == "stopped" {
		return s, err
	}
	t, err := x.c.Task(ctx, nil)
	if err != nil {
		return s, err
	}
	ended, err := t.Wait(ctx)
	if err != nil {
		return s, err
	}
	grace := time.NewTimer(stopGrace)
	defer grace.Stop()
	if err := ignoreMissing(t.Kill(ctx, syscall.SIGTERM)); err != nil {
		return s, err
	}
	select {
	case <-ended:
	case <-grace.C:
		if err := ignoreMissing(t.Kill(ctx, syscall.SIGKILL, containerd.WithKillAll)); err != nil {
			return s, err
		}
		select {
		case <-ended:
		case <-ctx.Done():
			return s, ctx.Err()
		}
	case <-ctx.Done():
		return s, ctx.Err()
	}
	s, err = c.state(ctx, x.c)
	s.Changed = true
	return s, err
}

// Remove deletes a stopped container, its files and its log. Removing one
// that is already gone is not an error.
func (c *Client) Remove(ctx context.Context, name string) (bool, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	x, err := c.load(ctx, name)
	if errdefs.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	s, err := c.state(ctx, x.c)
	if err != nil {
		return false, err
	}
	if s.State != "stopped" && s.State != "created" {
		return false, fmt.Errorf("%s is %s; stop it first", name, s.State)
	}
	if err := discard(ctx, x.c); err != nil {
		return false, err
	}
	if err := x.c.Delete(ctx, containerd.WithSnapshotCleanup); err != nil {
		return false, err
	}
	return true, errors.Join(logfile.Remove(c.log(name)), os.RemoveAll(c.etc(name)))
}

// Running names the containers that a stop of the engine would end.
func (c *Client) Running(ctx context.Context) ([]string, error) {
	all, err := c.List(ctx)
	var out []string
	for _, x := range all {
		if x.State != "stopped" {
			out = append(out, x.Name)
		}
	}
	return out, err
}

// Text describes a plan for people.
func (p Plan) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", p.Workload.Name)
	if p.Image != nil {
		fmt.Fprintf(&b, "  image    %s (%s)\n", p.Image.Name, p.Image.Digest)
	}
	if len(p.Process) > 0 {
		fmt.Fprintf(&b, "  runs     %q as user %s\n", p.Process, p.User)
	}
	limits := fmt.Sprintf("%d MiB memory, %d processes", p.Workload.MemoryBytes>>20, p.Workload.Pids)
	if p.Workload.MilliCPU > 0 {
		limits += fmt.Sprintf(", %.2f CPUs", float64(p.Workload.MilliCPU)/1000)
	}
	fmt.Fprintf(&b, "  limits   %s\n", limits)
	for _, v := range p.Workload.Volumes {
		access := ""
		if v.ReadOnly {
			access = ", read-only"
		}
		fmt.Fprintf(&b, "  volume   %s at %s%s\n", v.Name, v.Path, access)
	}
	if p.Workload.Networked() {
		fmt.Fprintf(&b, "  network  %s\n", p.Workload.Network)
	}
	for _, x := range p.Workload.Ports {
		fmt.Fprintf(&b, "  port     %s\n", x)
	}
	fmt.Fprintf(&b, "  action   %s\n", p.Action)
	for _, x := range p.Problems {
		fmt.Fprintf(&b, "  problem  %s: %s\n", x.Field, x.Reason)
	}
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "  note     %s\n", n)
	}
	return b.String()
}
