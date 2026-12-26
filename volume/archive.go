package volume

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A backup is an ordinary tar file:
//
//	goreecloud-volume.json       what this is
//	data, data/...               the files
//	goreecloud-volume-end.json   how much there was, and a SHA-256 over all of it
//
// Without the last entry, or if anything before it changed, it is refused.
// The checksum finds damage. It is not a signature: whoever can change the
// file can also change the checksum.
const (
	backupSchema = "goreecloud.containers.volume-backup/v1alpha1"
	headName     = "goreecloud-volume.json"
	endName      = "goreecloud-volume-end.json"
	maxRecord    = 64 << 10
	maxID        = 65535
)

// Summary says what a backup holds.
type Summary struct {
	Volume  string    `json:"volume"`
	Taken   time.Time `json:"takenAt"`
	Entries int64     `json:"entries"`
	Bytes   int64     `json:"bytes"`
	// Skipped counts sockets, pipes and device files, which hold no data.
	Skipped int64 `json:"skipped"`
	// Attributes counts files whose extended attributes are not included.
	Attributes int64  `json:"withoutAttributes"`
	SHA256     string `json:"sha256"`
}

type head struct {
	Schema string    `json:"schema"`
	Volume string    `json:"volume"`
	Taken  time.Time `json:"takenAt"`
}

// note adds everything that matters about one entry to the checksum. %q keeps
// names apart even when they are not valid text.
func note(h hash.Hash, x *tar.Header) {
	fmt.Fprintf(h, "%q %d %o %d %d %d %d %q\n", x.Name, x.Typeflag, x.Mode, x.Uid, x.Gid, x.Size, x.ModTime.UnixNano(), x.Linkname)
}

// Backup writes a volume to w. No container may be using it meanwhile.
func (s Store) Backup(name string, w io.Writer) (Summary, error) {
	if _, err := s.Read(name); err != nil {
		return Summary{}, err
	}
	root, err := os.OpenRoot(s.Data(name))
	if err != nil {
		return Summary{}, err
	}
	defer root.Close()
	h := head{backupSchema, name, time.Now().UTC().Truncate(time.Second)}
	b := &packer{root: root, w: tar.NewWriter(w), h: sha256.New(), links: map[[2]uint64]string{}}
	b.sum.Volume, b.sum.Taken = h.Volume, h.Taken
	if err := b.record(headName, h); err != nil {
		return b.sum, err
	}
	if err := b.add("."); err != nil {
		return b.sum, err
	}
	b.sum.SHA256 = hex.EncodeToString(b.h.Sum(nil))
	if err := b.record(endName, b.sum); err != nil {
		return b.sum, err
	}
	return b.sum, b.w.Close()
}

type packer struct {
	root  *os.Root
	w     *tar.Writer
	h     hash.Hash
	links map[[2]uint64]string
	sum   Summary
}

func (b *packer) record(name string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	x := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: b.sum.Taken, Format: tar.FormatPAX}
	note(b.h, x)
	b.h.Write(body)
	if err := b.w.WriteHeader(x); err != nil {
		return err
	}
	_, err = b.w.Write(body)
	return err
}

func (b *packer) add(name string) error {
	info, err := b.root.Lstat(name)
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	x := &tar.Header{
		Name: path.Join(dataDir, name), Mode: int64(st.Mode & 0o7777), Uid: int(st.Uid), Gid: int(st.Gid),
		ModTime: info.ModTime(), Format: tar.FormatPAX,
	}
	if x.Uid > maxID || x.Gid > maxID {
		return fmt.Errorf("%s belongs to a user outside the container's range", name)
	}
	switch info.Mode().Type() {
	case 0:
		x.Typeflag, x.Size = tar.TypeReg, info.Size()
		id := [2]uint64{uint64(st.Dev), st.Ino}
		if first, ok := b.links[id]; ok {
			x.Typeflag, x.Size, x.Linkname = tar.TypeLink, 0, first
		} else if st.Nlink > 1 {
			b.links[id] = x.Name
		}
	case os.ModeDir:
		x.Typeflag = tar.TypeDir
	case os.ModeSymlink:
		x.Typeflag = tar.TypeSymlink
		if x.Linkname, err = b.root.Readlink(name); err != nil {
			return err
		}
	default:
		b.sum.Skipped++
		return nil
	}
	b.sum.Entries++
	b.sum.Bytes += x.Size
	note(b.h, x)
	if err := b.w.WriteHeader(x); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if x.Typeflag != tar.TypeReg && x.Typeflag != tar.TypeDir {
		return nil
	}

	f, err := b.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, err := unix.Flistxattr(int(f.Fd()), nil); err == nil && n > 0 {
		b.sum.Attributes++
	}
	if x.Typeflag == tar.TypeReg {
		// A file that changes size meanwhile makes this fail, as it should.
		if n, err := io.Copy(io.MultiWriter(b.w, b.h), f); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		} else if n != x.Size {
			return fmt.Errorf("%s changed while it was read", name)
		}
		return nil
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	f.Close() // before going deeper, so that depth does not use up open files
	sort.Strings(names)
	for _, n := range names {
		if err := b.add(path.Join(name, n)); err != nil {
			return err
		}
	}
	return nil
}

// Check reads a backup to the end and compares it with its own checksum.
func Check(r io.Reader) (Summary, error) { return read(r, nil) }

// unpack writes a backup into dir, which must not exist yet.
func unpack(r io.Reader, dir string) (Summary, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return Summary{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Summary{}, err
	}
	defer root.Close()
	t := &target{root: root}
	sum, err := read(r, t)
	if err != nil {
		return sum, err
	}
	return sum, t.finish()
}

var errDamaged = errors.New("the backup is damaged or incomplete")

func damaged(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errDamaged, fmt.Sprintf(format, a...))
}

func read(r io.Reader, t *target) (Summary, error) {
	in, h := tar.NewReader(r), sha256.New()
	next := func() (*tar.Header, error) {
		x, err := in.Next()
		if errors.Is(err, errDamaged) {
			return nil, err
		} else if err != nil {
			return nil, damaged("%v", err)
		}
		return x, nil
	}
	record := func(x *tar.Header, v any) error {
		if x.Typeflag != tar.TypeReg || x.Size > maxRecord {
			return damaged("%s is not usable", x.Name)
		}
		note(h, x)
		b, err := io.ReadAll(io.TeeReader(in, h))
		if errors.Is(err, errDamaged) {
			return err
		} else if err != nil {
			return damaged("%v", err)
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			return damaged("%s: %v", x.Name, err)
		}
		return nil
	}

	x, err := in.Next()
	if errors.Is(err, errDamaged) {
		return Summary{}, err
	} else if err != nil || x.Name != headName {
		return Summary{}, errors.New("this is not a backup made by gccontainers")
	}
	var first head
	if err := record(x, &first); err != nil {
		return Summary{}, err
	}
	if first.Schema != backupSchema {
		return Summary{}, fmt.Errorf("this backup has the format %q, which this version cannot read", first.Schema)
	}
	got := Summary{Volume: first.Volume, Taken: first.Taken}
	kinds := map[string]byte{} // what each name turned out to be
	for {
		if x, err = next(); err != nil {
			return got, err
		}
		if x.Name == endName {
			break
		}
		if err := acceptable(x.Name, x, kinds); err != nil {
			return got, err
		}
		kinds[x.Name] = x.Typeflag
		got.Entries++
		got.Bytes += x.Size
		note(h, x)
		body := io.TeeReader(in, h)
		if t != nil {
			err = t.write(x, body)
		} else {
			_, err = io.Copy(io.Discard, body)
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return got, damaged("it ends too early")
		} else if err != nil {
			return got, err
		}
	}
	want := hex.EncodeToString(h.Sum(nil))
	var end Summary
	if err := record(x, &end); err != nil {
		return got, err
	}
	got.Skipped, got.Attributes, got.SHA256 = end.Skipped, end.Attributes, want
	if !end.Taken.Equal(got.Taken) {
		return got, damaged("its checksum does not match")
	}
	if end.Taken = got.Taken; end != got {
		return got, damaged("its checksum does not match")
	}
	if kinds[dataDir] != tar.TypeDir {
		return got, damaged("it holds no volume")
	}
	if _, err := in.Next(); errors.Is(err, errDamaged) {
		return got, err
	} else if err != io.EOF {
		return got, damaged("something follows its end")
	}
	// An encrypted backup shows only at its very end that nothing was cut off
	// or added, so the end has to be read as well.
	if n, err := io.Copy(io.Discard, io.LimitReader(r, 1)); errors.Is(err, errDamaged) {
		return got, err
	} else if err != nil {
		return got, damaged("%v", err)
	} else if n > 0 {
		return got, damaged("something follows its end")
	}
	return got, nil
}

// acceptable refuses anything Backup would not have written. A restore may
// be given a file from anywhere.
func acceptable(name string, x *tar.Header, kinds map[string]byte) error {
	if name != dataDir && !strings.HasPrefix(name, dataDir+"/") || path.Clean(name) != name || !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
		return damaged("%q is not a usable name", name)
	}
	if _, ok := kinds[name]; ok {
		return damaged("%q appears twice", name)
	}
	// A parent that is a real directory rules out writing through a symlink.
	if name != dataDir && kinds[path.Dir(name)] != tar.TypeDir {
		return damaged("%q has no folder", name)
	}
	if x.Uid < 0 || x.Uid > maxID || x.Gid < 0 || x.Gid > maxID || x.Mode&^0o7777 != 0 || x.Size < 0 {
		return damaged("%q has settings that cannot be used", name)
	}
	// Sparse files could claim any size, and other records would be dropped.
	for k := range x.PAXRecords {
		if !slices.Contains([]string{"path", "linkpath", "size", "uid", "gid", "mtime"}, k) {
			return damaged("%q has settings that cannot be used", name)
		}
	}
	if x.Format&tar.FormatGNU != 0 && x.Format&(tar.FormatPAX|tar.FormatUSTAR) == 0 {
		return damaged("%q has settings that cannot be used", name)
	}
	switch x.Typeflag {
	case tar.TypeReg:
	case tar.TypeDir, tar.TypeSymlink:
		if x.Size != 0 {
			return damaged("%q has settings that cannot be used", name)
		}
	case tar.TypeLink:
		if kinds[x.Linkname] != tar.TypeReg || x.Size != 0 {
			return damaged("%q links to something that is not in the backup", name)
		}
	default:
		return damaged("%q is of a kind that is not restored", name)
	}
	if name == dataDir && x.Typeflag != tar.TypeDir {
		return damaged("it holds no volume")
	}
	return nil
}

// target writes entries below one directory and cannot leave it.
type target struct {
	root *os.Root
	dirs []*tar.Header
}

func inside(name string) string {
	if name == dataDir {
		return "."
	}
	return strings.TrimPrefix(name, dataDir+"/")
}

func (t *target) write(x *tar.Header, body io.Reader) error {
	name := inside(x.Name)
	switch x.Typeflag {
	case tar.TypeDir:
		t.dirs = append(t.dirs, x)
		if name == "." {
			return nil
		}
		return t.root.Mkdir(name, 0o700)
	case tar.TypeSymlink:
		if err := t.root.Symlink(x.Linkname, name); err != nil {
			return err
		}
		if err := t.root.Lchown(name, x.Uid, x.Gid); err != nil {
			return err
		}
		return t.linkTime(name, x.ModTime)
	case tar.TypeLink:
		return t.root.Link(inside(x.Linkname), name)
	}
	f, err := t.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, body); err != nil {
		return err
	}
	if err := t.settle(f, x); err != nil {
		return err
	}
	return f.Close()
}

// linkTime sets the time of a symlink itself, never of what it points to.
func (t *target) linkTime(name string, at time.Time) error {
	dir, err := t.root.Open(path.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	ts, err := unix.TimeToTimespec(at)
	if err != nil {
		return err
	}
	return unix.UtimesNanoAt(int(dir.Fd()), path.Base(name), []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}

// finish sets the directories last, deepest first, because writing into one
// changes its time and may need rights that its own mode takes away.
func (t *target) finish() error {
	for i := len(t.dirs) - 1; i >= 0; i-- {
		x := t.dirs[i]
		f, err := t.root.Open(inside(x.Name))
		if err != nil {
			return err
		}
		err = t.settle(f, x)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// settle sets owner, mode and time. The owner comes first, since changing it
// clears the special mode bits.
func (t *target) settle(f *os.File, x *tar.Header) error {
	if err := f.Chown(x.Uid, x.Gid); err != nil {
		return err
	}
	if err := unix.Fchmod(int(f.Fd()), uint32(x.Mode)); err != nil {
		return err
	}
	return t.root.Chtimes(inside(x.Name), x.ModTime, x.ModTime)
}
