package ociimage

import (
	"context"
	"errors"
	"os"
	"path"
	"syscall"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

// materializeLayerLinks runs after the final verified regular-file write.
// No later overlay, whiteout, chmod or chown may operate on this tree.
// Like the existing private stage, this is not a hostile same-UID sandbox.
func materializeLayerLinks(ctx context.Context, root *os.Root, dirs, files map[string]os.FileInfo, links []layerLink) error {
	rf, err := root.Open(".")
	if err != nil {
		return err
	}
	mount, err := stagedMount(rf)
	rf.Close()
	if err != nil {
		return err
	}
	checkParents := func(n string) error {
		for p := path.Dir(n); ; p = path.Dir(p) {
			expected := dirs[p]
			info, err := root.Lstat(p)
			if err != nil || expected == nil || privateStoreInfo(info) != nil || !os.SameFile(expected, info) {
				return errors.New("link parent identity changed")
			}
			f, err := root.Open(p)
			if err != nil {
				return err
			}
			actual, statErr := f.Stat()
			id, mountErr := stagedMount(f)
			f.Close()
			if statErr != nil || mountErr != nil || !os.SameFile(info, actual) || id != mount {
				return errors.New("link parent mount or identity changed")
			}
			if p == "." {
				return nil
			}
		}
	}
	hardCounts := map[string]uint64{}
	checkTarget := func(n string) (os.FileInfo, error) {
		if err := checkParents(n); err != nil {
			return nil, err
		}
		info, err := root.Lstat(n)
		if err != nil || files[n] == nil || !os.SameFile(files[n], info) ||
			!info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return nil, errors.New("link target identity changed")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || uint64(st.Nlink) != 1+hardCounts[n] {
			return nil, errors.New("unexpected staged target link count")
		}
		f, err := regularinput.Open(root, n, info)
		if err != nil {
			return nil, err
		}
		actual, statErr := f.Stat()
		id, mountErr := stagedMount(f)
		f.Close()
		if statErr != nil || mountErr != nil || !os.SameFile(info, actual) || id != mount {
			return nil, errors.New("link target mount or identity changed")
		}
		return info, nil
	}
	created := map[string]os.FileInfo{}
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkParents(link.name); err != nil {
			return err
		}
		target, err := checkTarget(link.resolved)
		if err != nil {
			return err
		}
		if _, err := root.Lstat(link.name); !os.IsNotExist(err) {
			return errors.New("link destination already exists or is unavailable")
		}
		if link.symbolic {
			if err := root.Symlink(link.target, link.name); err != nil {
				return err
			}
		} else {
			if err := root.Link(link.resolved, link.name); err != nil {
				return err
			}
			hardCounts[link.resolved]++
		}
		info, err := root.Lstat(link.name)
		if err != nil || (link.symbolic && info.Mode()&os.ModeSymlink == 0) ||
			(!link.symbolic && !os.SameFile(target, info)) {
			return errors.New("created link identity mismatch")
		}
		created[link.name] = info
	}
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkParents(link.name); err != nil {
			return err
		}
		target, err := checkTarget(link.resolved)
		if err != nil {
			return err
		}
		info, err := root.Lstat(link.name)
		if err != nil || !os.SameFile(created[link.name], info) {
			return errors.New("staged link changed")
		}
		if link.symbolic {
			raw, err := root.Readlink(link.name)
			if err != nil || raw != link.target || info.Mode()&os.ModeSymlink == 0 {
				return errors.New("staged symlink changed")
			}
		} else if !os.SameFile(target, info) {
			return errors.New("staged hardlink changed")
		}
	}
	return nil
}
