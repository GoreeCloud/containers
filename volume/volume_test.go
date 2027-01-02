package volume

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// filled is a store with one volume that holds one of everything.
func filled(t *testing.T) Store {
	t.Helper()
	s := Store{t.TempDir()}
	must(t, s.Create("data", os.Getuid(), os.Getgid()))
	d := s.Data("data")
	old := time.Date(2001, 2, 3, 4, 5, 6, 789, time.UTC)
	must(t, os.MkdirAll(filepath.Join(d, "a/b"), 0o755))
	must(t, os.WriteFile(filepath.Join(d, "a/b/file"), []byte("hello"), 0o640))
	must(t, os.WriteFile(filepath.Join(d, "bad\xffname"), nil, 0o600))
	must(t, os.WriteFile(filepath.Join(d, "big"), bytes.Repeat([]byte("0123456789"), 30000), 0o600))
	must(t, os.Link(filepath.Join(d, "a/b/file"), filepath.Join(d, "same")))
	must(t, os.Symlink("/etc/passwd", filepath.Join(d, "out")))
	must(t, os.Symlink("nowhere", filepath.Join(d, "a/dangling")))
	must(t, os.Chmod(filepath.Join(d, "big"), 0o751|os.ModeSetgid))
	must(t, os.Chtimes(filepath.Join(d, "a/b/file"), old, old))
	must(t, os.Chmod(filepath.Join(d, "a/b"), 0o555))
	must(t, os.Chtimes(filepath.Join(d, "a/b"), old, old))
	must(t, syscall.Mkfifo(filepath.Join(d, "pipe"), 0o600))
	// Everything gets an old time, so that a time that is not restored shows.
	ts := []unix.Timespec{unix.NsecToTimespec(old.UnixNano()), unix.NsecToTimespec(old.UnixNano())}
	for _, l := range []string{"out", "a/dangling", "a", "."} {
		must(t, unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(d, l), ts, unix.AT_SYMLINK_NOFOLLOW))
	}
	t.Cleanup(func() { // read-only folders would stop the test's own cleanup
		filepath.Walk(s.Dir, func(p string, i os.FileInfo, err error) error {
			if err == nil && i.IsDir() {
				os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return s
}

// tree lists everything that a restore must bring back.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	inode := map[uint64]string{}
	must(t, filepath.Walk(dir, func(p string, i os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		st := i.Sys().(*syscall.Stat_t)
		line := fmt.Sprintf("%q %v %d:%d", rel, i.Mode(), st.Uid, st.Gid)
		switch {
		case i.Mode().Type() == os.ModeNamedPipe:
			return nil
		case i.Mode().Type() == os.ModeSymlink:
			to, _ := os.Readlink(p)
			line += " -> " + to
		case i.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %x", sha256.Sum256(b))
			if first, ok := inode[st.Ino]; ok {
				line += " same as " + first
			}
			inode[st.Ino] = rel
		}
		line += " " + i.ModTime().UTC().String()
		out.WriteString(line + "\n")
		return nil
	}))
	return out.String()
}

func TestBackupRestoresEverything(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	sum, err := s.Backup("data", &b)
	must(t, err)
	// ".", a, a/b, a/b/file, a/dangling, bad name, big, out, same
	if sum.Entries != 9 || sum.Skipped != 1 || sum.Bytes != 300005 || sum.Volume != "data" {
		t.Fatalf("%+v", sum)
	}
	checked, err := Check(bytes.NewReader(b.Bytes()))
	must(t, err)
	restored, err := s.Restore("copy", bytes.NewReader(b.Bytes()))
	must(t, err)
	if checked != restored || checked.SHA256 != sum.SHA256 {
		t.Fatalf("%+v\n%+v\n%+v", sum, checked, restored)
	}
	if want, got := tree(t, s.Data("data")), tree(t, s.Data("copy")); want != got || !strings.Contains(got, "same as") {
		t.Fatalf("restored something else:\n%s\n%s", want, got)
	}
	if m, err := s.Read("copy"); err != nil || m.Name != "copy" {
		t.Fatal(m, err)
	}
}

func TestDamageIsAlwaysFound(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	_, err := s.Backup("data", &b)
	must(t, err)
	refused := func(what string, body []byte) {
		t.Helper()
		if _, err := s.Restore("copy", bytes.NewReader(body)); err == nil {
			t.Fatalf("accepted a backup with %s", what)
		}
		if names, _ := s.List(); len(names) != 1 {
			t.Fatalf("%s left a volume behind: %v", what, names)
		}
	}
	whole := b.Bytes()
	for cut := 0; cut < len(whole)-1024; cut += 4099 {
		refused(fmt.Sprintf("its end cut off at %d", cut), whole[:cut])
	}
	changed := 0
	for i := 0; i < len(whole)-1024; i += 1021 {
		body := bytes.Clone(whole)
		body[i] ^= 0x20
		sum, err := Check(bytes.NewReader(body))
		// A few bytes are padding that carries nothing.
		if err != nil {
			changed++
		} else if again, _ := Check(bytes.NewReader(whole)); sum != again {
			t.Fatalf("a change at %d went unnoticed", i)
		}
	}
	if changed < 250 {
		t.Fatalf("only %d changes were noticed", changed)
	}
	refused("something after its end", append(bytes.Clone(whole[:len(whole)-1024]), whole...))
	if left, _ := filepath.Glob(filepath.Join(s.Dir, ".new-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// forge makes a backup with a correct checksum from whatever it is given.
func forge(t *testing.T, entries ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	w, h := tar.NewWriter(&b), sha256.New()
	at := time.Unix(1, 0).UTC()
	put := func(x *tar.Header, body []byte) {
		x.ModTime, x.Size, x.Format = at, int64(len(body)), tar.FormatPAX
		note(h, x)
		h.Write(body)
		must(t, w.WriteHeader(x))
		w.Write(body)
	}
	first, _ := json.Marshal(head{backupSchema, "v", at})
	put(&tar.Header{Typeflag: tar.TypeReg, Name: headName, Mode: 0o600}, first)
	sum := Summary{Volume: "v", Taken: at}
	for _, x := range entries {
		var body []byte
		if x.Typeflag == tar.TypeReg {
			body = []byte("x")
		}
		put(x, body)
		sum.Entries++
		sum.Bytes += int64(len(body))
	}
	sum.SHA256 = hex.EncodeToString(h.Sum(nil))
	last, _ := json.Marshal(sum)
	put(&tar.Header{Typeflag: tar.TypeReg, Name: endName, Mode: 0o600}, last)
	must(t, w.Close())
	return b.Bytes()
}

func TestHostileBackups(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	top := func() *tar.Header {
		return &tar.Header{Typeflag: tar.TypeDir, Name: "data", Mode: 0o755, Uid: uid, Gid: gid}
	}
	file := func(name string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Uid: uid, Gid: gid}
	}
	link := func(kind byte, name, to string) *tar.Header {
		return &tar.Header{Typeflag: kind, Name: name, Linkname: to, Mode: 0o777, Uid: uid, Gid: gid}
	}
	s := Store{filepath.Join(t.TempDir(), "volumes")}
	must(t, os.Mkdir(s.Dir, 0o700))
	if _, err := s.Restore("good", bytes.NewReader(forge(t, top(), file("data/x")))); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for what, entries := range map[string][]*tar.Header{
		"a parent folder":         {top(), file("data/../../x")},
		"a full path":             {top(), file("/x")},
		"another name":            {top(), file("volume.json")},
		"a file through a link":   {top(), link(tar.TypeSymlink, "data/l", ".."), file("data/l/x")},
		"a link to the outside":   {top(), link(tar.TypeLink, "data/l", "/etc/passwd")},
		"a link to a symlink":     {top(), link(tar.TypeSymlink, "data/s", "/etc/passwd"), link(tar.TypeLink, "data/l", "data/s")},
		"the same name twice":     {top(), file("data/x"), file("data/x")},
		"a file as its top":       {file("data")},
		"a symlink as its top":    {link(tar.TypeSymlink, "data", "/etc")},
		"nothing":                 {},
		"no folder":               {top(), file("data/no/x")},
		"a device":                {top(), {Typeflag: tar.TypeChar, Name: "data/d", Devmajor: 1, Devminor: 3, Uid: uid, Gid: gid}},
		"a user out of range":     {top(), {Typeflag: tar.TypeReg, Name: "data/x", Uid: 70000, Gid: gid}},
		"attributes to be hidden": {top(), {Typeflag: tar.TypeReg, Name: "data/x", Uid: uid, Gid: gid, PAXRecords: map[string]string{"SCHILY.xattr.user.x": "1"}}},
	} {
		if _, err := s.Restore("bad", bytes.NewReader(forge(t, entries...))); !errors.Is(err, errDamaged) {
			t.Errorf("%s: %v", what, err)
		}
	}
	around, _ := os.ReadDir(filepath.Dir(s.Dir))
	if names, _ := s.List(); len(names) != 1 || len(around) != 1 {
		t.Errorf("something was written: %v %v", names, around)
	}
	if _, err := Check(strings.NewReader("not a backup at all")); err == nil || strings.Contains(err.Error(), "damaged") {
		t.Errorf("%v", err)
	}
}

func TestNothingIsReplaced(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	_, err := s.Backup("data", &b)
	must(t, err)
	before := tree(t, s.Data("data"))
	if _, err := s.Restore("data", &b); err == nil || !strings.Contains(err.Error(), "already is") {
		t.Fatalf("%v", err)
	}
	if err := s.Create("data", 0, 0); err == nil {
		t.Fatal("created twice")
	}
	if tree(t, s.Data("data")) != before {
		t.Fatal("the volume changed")
	}
	from, to := filepath.Join(s.Dir, "from"), filepath.Join(s.Dir, "to")
	must(t, os.WriteFile(from, []byte("new"), 0o600))
	must(t, os.WriteFile(to, []byte("old"), 0o600))
	if err := Name(from, to); err == nil {
		t.Fatal("replaced a file")
	}
	if got, _ := os.ReadFile(to); string(got) != "old" {
		t.Fatalf("%s", got)
	}
}

func TestInterruptedWorkIsFinished(t *testing.T) {
	s := filled(t)
	must(t, os.MkdirAll(filepath.Join(s.Dir, ".new-123/data"), 0o700))
	must(t, os.MkdirAll(filepath.Join(s.Dir, ".gone-old/data"), 0o700))
	must(t, os.WriteFile(filepath.Join(s.Dir, ".new-file"), nil, 0o600))
	must(t, os.Symlink(s.Data("data"), filepath.Join(s.Dir, ".new-link")))
	if names, _ := s.List(); len(names) != 1 {
		t.Fatalf("half a volume is shown: %v", names)
	}
	must(t, s.Create("next", os.Getuid(), os.Getgid()))
	must(t, s.Remove("next"))
	ents, _ := os.ReadDir(s.Dir)
	if len(ents) != 1 || ents[0].Name() != "data" {
		t.Fatalf("%v", ents)
	}
	if _, err := s.Read("next"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%v", err)
	}
	must(t, os.WriteFile(filepath.Join(s.Dir, "data", metaFile), []byte("{}"), 0o600))
	if _, err := s.Read("data"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a damaged record looks like %v", err)
	}
}

// slow gives its second half only once it is told to.
type slow struct {
	first, rest   io.Reader
	reached, gate chan struct{}
}

func (s *slow) Read(b []byte) (int, error) {
	if n, err := s.first.Read(b); err != io.EOF {
		return n, err
	}
	if s.reached != nil {
		close(s.reached)
		s.reached = nil
		<-s.gate
	}
	return s.rest.Read(b)
}

func TestARestoreRunsBesideOtherWork(t *testing.T) {
	s := filled(t)
	var b bytes.Buffer
	_, err := s.Backup("data", &b)
	must(t, err)
	half := b.Len() / 2
	in := &slow{bytes.NewReader(b.Bytes()[:half]), bytes.NewReader(b.Bytes()[half:]), make(chan struct{}), make(chan struct{})}
	reached, done := in.reached, make(chan error)
	go func() { _, err := s.Restore("slow", in); done <- err }()
	<-reached
	// Each of these first sweeps up what is unfinished.
	must(t, s.Create("other", os.Getuid(), os.Getgid()))
	_, err = s.Restore("quick", bytes.NewReader(b.Bytes()))
	must(t, err)
	must(t, s.Remove("other"))
	if _, err := s.Read("slow"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("half a volume has its name already: %v", err)
	}
	close(in.gate)
	must(t, <-done)
	if want, got := tree(t, s.Data("data")), tree(t, s.Data("slow")); want != got {
		t.Fatalf("restored something else:\n%s\n%s", want, got)
	}
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 3 {
		t.Fatalf("something is left behind: %v", ents)
	}
}

func TestOnlyOneOfTwoRestoresGetsAName(t *testing.T) {
	// Plain files only: clearing away closed folders takes rights that the real
	// step has and a test does not.
	s := Store{t.TempDir()}
	must(t, s.Create("data", os.Getuid(), os.Getgid()))
	must(t, os.WriteFile(filepath.Join(s.Data("data"), "file"), []byte("hello"), 0o600))
	var b bytes.Buffer
	_, err := s.Backup("data", &b)
	must(t, err)
	errs := make(chan error)
	const many = 8
	for range many {
		go func() { _, err := s.Restore("copy", bytes.NewReader(b.Bytes())); errs <- err }()
	}
	good := 0
	for range many {
		if <-errs == nil {
			good++
		}
	}
	if good != 1 {
		t.Fatalf("%d of %d got the name", good, many)
	}
	if want, got := tree(t, s.Data("data")), tree(t, s.Data("copy")); want != got {
		t.Fatal("it holds something else")
	}
	must(t, s.Create("last", os.Getuid(), os.Getgid()))
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 3 {
		t.Fatalf("something is left behind: %v", ents)
	}
}

type fullDisk struct{ left int }

func (f *fullDisk) Write(b []byte) (int, error) {
	if f.left -= len(b); f.left < 0 {
		return 0, syscall.ENOSPC
	}
	return len(b), nil
}

func TestFullDiskIsReported(t *testing.T) {
	if _, err := filled(t).Backup("data", &fullDisk{100000}); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("%v", err)
	}
}

func FuzzCheck(f *testing.F) {
	s := Store{f.TempDir()}
	if err := s.Create("v", os.Getuid(), os.Getgid()); err != nil {
		f.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.Data("v"), "x"), []byte("x"), 0o600)
	var b bytes.Buffer
	if _, err := s.Backup("v", &b); err != nil {
		f.Fatal(err)
	}
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		sum, err := Check(bytes.NewReader(in))
		if err == nil && sum.SHA256 == "" {
			t.Fatal("accepted without a checksum")
		}
	})
}
