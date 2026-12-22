package inventory

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	version "github.com/containerd/containerd/api/services/version/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Narrow interfaces deliberately omit all write operations.
type VersionReader interface {
	Version(context.Context, *emptypb.Empty, ...grpc.CallOption) (*version.VersionResponse, error)
}
type ContainerReader interface {
	List(context.Context, *containers.ListContainersRequest, ...grpc.CallOption) (*containers.ListContainersResponse, error)
}
type ImageReader interface {
	List(context.Context, *images.ListImagesRequest, ...grpc.CallOption) (*images.ListImagesResponse, error)
}

type Adapter struct {
	Version    VersionReader
	Containers ContainerReader
	Images     ImageReader
}
type Container struct {
	ID    string `json:"id"`
	Image string `json:"image"`
	State string `json:"state"`
}
type Image struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Size   int64  `json:"descriptorSize"`
}
type Snapshot struct {
	Schema        string      `json:"schema"`
	Namespace     string      `json:"namespace"`
	EngineVersion string      `json:"engineVersion"`
	Containers    []Container `json:"containers"`
	Images        []Image     `json:"images"`
	Atomic        bool        `json:"atomic"`
	Executable    bool        `json:"executable"`
}

var scopeRE = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
var idRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
var digestRE = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var versionRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")

func safeRef(s string) bool {
	if len(s) == 0 || len(s) > 512 || strings.Contains(s, "..") || strings.Contains(s, "://") || strings.Contains(s, "//") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return false
	}
	// An @ suffix is accepted only as a SHA-256 digest, never URL user information.
	if strings.Contains(s, "@") {
		name, digest, ok := strings.Cut(s, "@")
		if !ok || name == "" || !digestRE.MatchString(digest) {
			return false
		}
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-/:@", r)) {
			return false
		}
	}
	return true
}
func (a Adapter) Observe(ctx context.Context, namespace string) (Snapshot, error) {
	var zero Snapshot
	if ctx == nil || !scopeRE.MatchString(namespace) || a.Version == nil || a.Containers == nil || a.Images == nil {
		return zero, errors.New("invalid observation configuration")
	}
	// Scope is an explicit routing parameter, not authentication or authorization.
	// Discard inherited outgoing metadata; this prototype is not an authenticated transport.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("containerd-namespace", namespace))
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	v, e := a.Version.Version(ctx, &emptypb.Empty{})
	if e != nil || v == nil || !versionRE.MatchString(v.Version) {
		return zero, errors.New("version unavailable or invalid")
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	c, e := a.Containers.List(ctx, &containers.ListContainersRequest{})
	if e != nil || c == nil || len(c.Containers) > 4096 {
		return zero, errors.New("container inventory unavailable or exceeds limit")
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	i, e := a.Images.List(ctx, &images.ListImagesRequest{})
	if e != nil || i == nil || len(i.Images) > 4096 {
		return zero, errors.New("image inventory unavailable or exceeds limit")
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	out := Snapshot{Schema: "goreecloud.inventory/v1alpha1", Namespace: namespace, EngineVersion: v.Version, Containers: []Container{}, Images: []Image{}, Atomic: false, Executable: false}
	seen := map[string]bool{}
	for _, item := range c.Containers {
		if item == nil || !idRE.MatchString(item.ID) || seen[item.ID] || (item.Image != "" && !safeRef(item.Image)) {
			return zero, errors.New("invalid container metadata")
		}
		seen[item.ID] = true
		// Do not expose labels, specifications, extensions, snapshot paths or runtime settings.
		out.Containers = append(out.Containers, Container{ID: item.ID, Image: item.Image, State: "unknown"})
	}
	seen = map[string]bool{}
	for _, item := range i.Images {
		if item == nil || !safeRef(item.Name) || seen[item.Name] || item.Target == nil || !digestRE.MatchString(item.Target.Digest) || item.Target.Size < 0 {
			return zero, errors.New("invalid image metadata")
		}
		seen[item.Name] = true
		out.Images = append(out.Images, Image{Name: item.Name, Digest: item.Target.Digest, Size: item.Target.Size})
	}
	sort.Slice(out.Containers, func(i, j int) bool { return out.Containers[i].ID < out.Containers[j].ID })
	sort.Slice(out.Images, func(i, j int) bool { return out.Images[i].Name < out.Images[j].Name })
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	return out, nil
}
