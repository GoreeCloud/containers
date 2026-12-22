package inventory

import (
	"context"
	"encoding/json"
	"errors"
	containers "github.com/containerd/containerd/api/services/containers/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	version "github.com/containerd/containerd/api/services/version/v1"
	"github.com/containerd/containerd/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"strings"
	"testing"
)

type fakeV struct {
	v   *version.VersionResponse
	err error
}

func (f fakeV) Version(context.Context, *emptypb.Empty, ...grpc.CallOption) (*version.VersionResponse, error) {
	return f.v, f.err
}

type fakeC struct {
	t    *testing.T
	list []*containers.Container
	err  error
}

func (f fakeC) List(ctx context.Context, _ *containers.ListContainersRequest, _ ...grpc.CallOption) (*containers.ListContainersResponse, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	if got := md.Get("containerd-namespace"); len(got) != 1 || got[0] != "demo" || len(md.Get("authorization")) != 0 {
		f.t.Errorf("unexpected scope metadata")
	}
	if _, ok := ctx.Deadline(); !ok {
		f.t.Error("missing deadline")
	}
	return &containers.ListContainersResponse{Containers: f.list}, f.err
}

type fakeI struct {
	list []*images.Image
	err  error
}

func (f fakeI) List(context.Context, *images.ListImagesRequest, ...grpc.CallOption) (*images.ListImagesResponse, error) {
	return &images.ListImagesResponse{Images: f.list}, f.err
}
func fixture(t *testing.T) Adapter {
	return Adapter{
		Version:    fakeV{v: &version.VersionResponse{Version: "2.4.3", Revision: "ignored-revision"}},
		Containers: fakeC{t: t, list: []*containers.Container{{ID: "web", Image: "nginx:1.27", Labels: map[string]string{"private": "synthetic-secret"}}, {ID: "db", Image: "postgres:17"}}},
		Images:     fakeI{list: []*images.Image{{Name: "postgres:17", Target: &types.Descriptor{Digest: "sha256:" + strings.Repeat("a", 64), Size: 123}}, {Name: "nginx:1.27", Target: &types.Descriptor{Digest: "sha256:" + strings.Repeat("b", 64), Size: 456}}}},
	}
}
func TestObservation(t *testing.T) {
	a := fixture(t)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "synthetic-secret", "containerd-namespace", "wrong"))
	out, e := a.Observe(ctx, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if out.Atomic || out.Executable || out.Containers[0].ID != "db" || out.Images[0].Name != "nginx:1.27" || out.Containers[0].State != "unknown" {
		t.Fatalf("incorrect snapshot: %+v", out)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "synthetic-secret") || strings.Contains(string(b), "ignored-revision") {
		t.Fatal("unexpected metadata")
	}
	t.Log(string(b))
}
func TestReject(t *testing.T) {
	cases := map[string]func(*Adapter){
		"missing reader":      func(a *Adapter) { a.Images = nil },
		"version failure":     func(a *Adapter) { a.Version = fakeV{err: errors.New("synthetic secret")} },
		"invalid version":     func(a *Adapter) { a.Version = fakeV{v: &version.VersionResponse{Version: "\n"}} },
		"container failure":   func(a *Adapter) { a.Containers = fakeC{t: t, err: errors.New("synthetic secret")} },
		"image failure":       func(a *Adapter) { a.Images = fakeI{err: errors.New("synthetic secret")} },
		"duplicate container": func(a *Adapter) { a.Containers = fakeC{t: t, list: []*containers.Container{{ID: "db"}, {ID: "db"}}} },
		"invalid ID":          func(a *Adapter) { a.Containers = fakeC{t: t, list: []*containers.Container{{ID: "../outside"}}} },
		"nil container":       func(a *Adapter) { a.Containers = fakeC{t: t, list: []*containers.Container{nil}} },
		"oversized":           func(a *Adapter) { a.Containers = fakeC{t: t, list: make([]*containers.Container, 4097)} },
		"invalid digest": func(a *Adapter) {
			a.Images = fakeI{list: []*images.Image{{Name: "x", Target: &types.Descriptor{Digest: "invalid"}}}}
		},
		"negative size": func(a *Adapter) {
			a.Images = fakeI{list: []*images.Image{{Name: "x", Target: &types.Descriptor{Digest: "sha256:" + strings.Repeat("a", 64), Size: -1}}}}
		},
		"missing target": func(a *Adapter) { a.Images = fakeI{list: []*images.Image{{Name: "x"}}} },
		"invalid image ref": func(a *Adapter) {
			a.Images = fakeI{list: []*images.Image{{Name: "https://user:password@example.com/x"}}}
		},
	}
	for n, change := range cases {
		t.Run(n, func(t *testing.T) {
			a := fixture(t)
			change(&a)
			out, e := a.Observe(context.Background(), "demo")
			if e == nil || out.Schema != "" || out.Containers != nil || out.Images != nil || strings.Contains(e.Error(), "synthetic secret") {
				t.Fatalf("did not fail closed")
			}
		})
	}
}
func TestCancelledAndInvalidScope(t *testing.T) {
	a := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := a.Observe(ctx, "demo"); e == nil {
		t.Fatal("cancelled request accepted")
	}
	if _, e := a.Observe(context.Background(), ""); e == nil {
		t.Fatal("missing scope accepted")
	}
}

func TestReferenceMetadataBoundary(t *testing.T) {
	for _, ref := range []string{"nginx:1.27", "registry.example:5000/team/app:tag", "app@sha256:" + strings.Repeat("a", 64)} {
		if !safeRef(ref) {
			t.Errorf("valid fixture rejected: %s", ref)
		}
	}
	for _, ref := range []string{"https://user:password@example.com/x", "user:password@example.com/x", "x@@sha256:" + strings.Repeat("a", 64), "x//y", "/x", "x/", "x@sha256:invalid"} {
		if safeRef(ref) {
			t.Errorf("invalid metadata accepted")
		}
	}
	a := fixture(t)
	a.Images = fakeI{list: []*images.Image{{Name: "https://user:password@example.com/x", Target: &types.Descriptor{Digest: "sha256:" + strings.Repeat("a", 64), Size: 1}}}}
	if out, e := a.Observe(context.Background(), "demo"); e == nil || out.Schema != "" {
		t.Fatal("credential-bearing URI accepted")
	}
}
