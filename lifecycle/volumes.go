package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/containerd/errdefs"

	"github.com/GoreeCloud/containers/volume"
	"github.com/GoreeCloud/containers/workload"
)

// planVolumes looks at each volume a container asks for. Anything that would
// surprise its owner is said before the container starts.
func (c *Client) planVolumes(ctx context.Context, p *Plan, bad func(string, string)) error {
	if len(p.Workload.Volumes) == 0 {
		return nil
	}
	users, err := c.volumeUsers(ctx)
	if err != nil {
		return err
	}
	note := func(format string, a ...any) { p.Notes = append(p.Notes, fmt.Sprintf(format, a...)) }
	for i, v := range p.Workload.Volumes {
		if !workload.ValidName(v.Name) {
			continue // already reported
		}
		field := fmt.Sprintf("volumes[%d]", i)
		_, err := c.volumes.Read(v.Name)
		if errors.Is(err, os.ErrNotExist) {
			// Quietly starting on an empty volume would hide a loss of data.
			if slices.ContainsFunc(users[v.Name], func(u user) bool { return u.name == p.Workload.Name }) {
				bad(field, "volume "+v.Name+" has disappeared since the container was created; restore it from a backup, or remove the container first to start with an empty one")
				continue
			}
			if v.ReadOnly {
				bad(field, "volume "+v.Name+" does not exist, and a new one would be empty and read-only")
				continue
			}
			p.create = append(p.create, v.Name)
			note("volume %s does not exist yet; it will be created empty, for user %d", v.Name, p.uid)
			continue
		} else if err != nil {
			bad(field, err.Error())
			continue
		}
		owner, err := c.volumes.Owner(v.Name)
		if err != nil {
			bad(field, err.Error())
			continue
		}
		if owner != p.uid && p.uid != 0 && !v.ReadOnly {
			note("volume %s belongs to user %d, but the container runs as user %d and may not be able to write there", v.Name, owner, p.uid)
		}
		for _, u := range users[v.Name] {
			if u.name != p.Workload.Name {
				note("volume %s is also used by %s", v.Name, u.name)
			}
		}
	}
	return nil
}

type user struct {
	name   string
	active bool
}

// volumeUsers says which containers use each volume. It goes by what each
// container would really mount, so containers made by others count too.
func (c *Client) volumeUsers(ctx context.Context) (map[string][]user, error) {
	all, err := c.c.Containers(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]user{}
	for _, x := range all {
		s, err := x.Spec(ctx)
		if errdefs.IsNotFound(err) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("read the settings of %s: %w", x.ID(), err)
		}
		st, err := c.state(ctx, x)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, m := range s.Mounts {
			if rel, ok := strings.CutPrefix(m.Source, c.volumes.Dir()+"/"); ok {
				name, _, _ := strings.Cut(rel, "/")
				if !seen[name] {
					seen[name] = true
					out[name] = append(out[name], user{x.ID(), st.State != "stopped"})
				}
			}
		}
	}
	return out, nil
}

// Volume is one named place for files.
type Volume struct {
	Name    string    `json:"name"`
	Created time.Time `json:"createdAt"`
	UsedBy  []string  `json:"usedBy"`
}

// ListVolumes reads every volume by name.
func (c *Client) ListVolumes(ctx context.Context) ([]Volume, error) {
	ctx, cancel := within(ctx)
	defer cancel()
	names, err := c.volumes.List()
	if err != nil {
		return nil, err
	}
	users, err := c.volumeUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := []Volume{}
	for _, n := range names {
		m, err := c.volumes.Read(n)
		if err != nil {
			return nil, err
		}
		v := Volume{n, m.Created, []string{}}
		for _, u := range users[n] {
			v.UsedBy = append(v.UsedBy, u.name)
		}
		out = append(out, v)
	}
	return out, nil
}

// unused refuses a volume that containers use. With activeOnly, stopped
// containers do not count.
func (c *Client) unused(ctx context.Context, name string, activeOnly bool, advice string) error {
	ctx, cancel := within(ctx)
	defer cancel()
	users, err := c.volumeUsers(ctx)
	if err != nil {
		return err
	}
	var by []string
	for _, u := range users[name] {
		if u.active || !activeOnly {
			by = append(by, u.name)
		}
	}
	if len(by) > 0 {
		return fmt.Errorf("volume %s is used by %s; %s", name, strings.Join(by, ", "), advice)
	}
	return nil
}

// RemoveVolume deletes a volume that no container uses. Removing one that is
// already gone is not an error.
func (c *Client) RemoveVolume(ctx context.Context, name string) (bool, error) {
	if _, err := os.Lstat(c.volumes.Dir() + "/" + name); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := c.unused(ctx, name, false, "remove that first"); err != nil {
		return false, err
	}
	err := c.volumes.Remove(ctx, name)
	return err == nil, err
}

// BackupVolume writes a volume to w. Files that change meanwhile would make
// a backup that never existed, so nothing may be running on it.
func (c *Client) BackupVolume(ctx context.Context, name string, w io.Writer) (volume.Summary, error) {
	if _, err := c.volumes.Read(name); errors.Is(err, os.ErrNotExist) {
		return volume.Summary{}, fmt.Errorf("there is no volume named %s", name)
	} else if err != nil {
		return volume.Summary{}, err
	}
	if err := c.unused(ctx, name, true, "stop that first, so that the files do not change"); err != nil {
		return volume.Summary{}, err
	}
	return c.volumes.Backup(ctx, name, w)
}

// RestoreVolume makes a new volume from a backup. It never changes a volume
// that is there. private is the text of the key for an encrypted backup.
func (c *Client) RestoreVolume(ctx context.Context, name string, r io.Reader, private []byte) (volume.Summary, error) {
	return c.volumes.Restore(ctx, name, r, private)
}
