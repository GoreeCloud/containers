package volume

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/GoreeCloud/containers/internal/atomicpublish"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/GoreeCloud/containers/internal/regularinput"
)

const maxBackupEntries = 4096
const maxBackupDepth = 64
const maxBackupBytes int64 = 256 << 20

type BackupReport struct {
	Directory             string `json:"directory"`
	ContentSHA256         string `json:"contentSHA256"`
	Files                 int    `json:"files"`
	Bytes                 int64  `json:"bytes"`
	Restored              bool   `json:"restored"`
	ApplicationConsistent bool   `json:"applicationConsistent"`
	MountVerified         bool   `json:"mountVerified"`
	entries               int
}

func mountIdentity(f *os.File) (uint64, error) {
	data, e := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if e != nil {
		return 0, e
	}
	defer data.Close()
	raw, e := io.ReadAll(io.LimitReader(data, 65537))
	if e != nil || len(raw) > 65536 {
		return 0, errors.New("mount identity unavailable")
	}
	var id uint64
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "mnt_id:") {
			n, e := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:")), 10, 64)
			if e != nil || n == 0 || id != 0 {
				return 0, errors.New("invalid mount identity")
			}
			id = n
		}
	}
	if id == 0 {
		return 0, errors.New("missing mount identity")
	}
	return id, nil
}
func rootMount(r *os.Root) (uint64, error) {
	f, e := r.Open(".")
	if e != nil {
		return 0, e
	}
	defer f.Close()
	return mountIdentity(f)
}
func safePayload(i os.FileInfo) bool {
	if i == nil || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || i.Mode().Perm()&0077 != 0 {
		return false
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && (i.IsDir() || (i.Mode().IsRegular() && st.Nlink == 1))
}
func samePayload(a, b os.FileInfo) bool {
	if !safePayload(a) || !safePayload(b) || !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() {
		return false
	}
	return a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}

// Check cancellation between bounded reads; a blocked filesystem read
// itself is not made interruptible by this wrapper.
type cancellablePayloadReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r cancellablePayloadReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}

// Copy a quiesced, owner-private regular-file/directory subset. The digest
// covers normalized private modes, relative names, lengths and bytes. Never
// follow links, cross open-file mount boundaries or copy extended metadata.
func copyPayload(ctx context.Context, src, dst *os.Root) (BackupReport, error) {
	return copyPayloadWithSync(ctx, src, dst, false)
}
func copyPayloadWithSync(ctx context.Context, src, dst *os.Root, syncSource bool) (BackupReport, error) {
	var report BackupReport
	sm, e := rootMount(src)
	if e != nil {
		return report, e
	}
	var dm uint64
	if dst != nil {
		dm, e = rootMount(dst)
		if e != nil {
			return report, e
		}
	}
	h := sha256.New()
	entries := 0
	var walk func(string, int) error
	walk = func(rel string, depth int) error {
		if depth > maxBackupDepth {
			return errors.New("volume traversal depth bound exceeded")
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		info, e := src.Lstat(rel)
		if e != nil || !safePayload(info) {
			return errors.New("unsafe volume payload entry")
		}
		entries++
		if entries > maxBackupEntries {
			return errors.New("backup entry bound exceeded")
		}
		if info.IsDir() {
			if dst != nil && rel != "." {
				if e = dst.Mkdir(rel, 0700); e != nil {
					return e
				}
			}
			f, e := src.Open(rel)
			if e != nil {
				return e
			}
			defer f.Close()
			opened, e := f.Stat()
			if e != nil || !samePayload(info, opened) {
				return errors.New("volume directory changed")
			}
			m, e := mountIdentity(f)
			if e != nil || m != sm {
				return errors.New("volume source mount boundary crossed")
			}
			names, e := f.Readdirnames(maxBackupEntries + 1)
			if e != nil && e != io.EOF {
				return e
			}
			if len(names) > maxBackupEntries {
				return errors.New("backup directory bound exceeded")
			}
			sort.Strings(names)
			fmt.Fprintf(h, "d:%d:%s\n", len(rel), rel)
			for _, n := range names {
				if e = walk(filepath.Join(rel, n), depth+1); e != nil {
					return e
				}
			}
			after, e := src.Lstat(rel)
			if e != nil || !samePayload(info, after) {
				return errors.New("volume directory changed during copy")
			}
			if dst == nil {
				if syncSource {
					return f.Sync()
				}
				return nil
			}
			d, e := dst.Open(rel)
			if e != nil {
				return e
			}
			defer d.Close()
			m, e = mountIdentity(d)
			if e != nil || m != dm {
				return errors.New("volume destination mount boundary crossed")
			}
			return d.Sync()
		}
		if info.Size() < 0 || info.Size() > maxBackupBytes-report.Bytes {
			return errors.New("volume backup byte bound exceeded")
		}
		in, e := regularinput.Open(src, rel, info)
		if e != nil {
			return e
		}
		defer in.Close()
		m, e := mountIdentity(in)
		if e != nil || m != sm {
			return errors.New("volume source mount boundary crossed")
		}
		var target io.Writer = h
		var out *os.File
		if dst != nil {
			out, e = dst.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
			if e != nil {
				return e
			}
			defer out.Close()
			m, e = mountIdentity(out)
			if e != nil || m != dm {
				return errors.New("volume destination mount boundary crossed")
			}
			target = io.MultiWriter(out, h)
		}
		fmt.Fprintf(h, "f:%d:%s:600:%d\n", len(rel), rel, info.Size())
		n, e := io.CopyN(target, cancellablePayloadReader{ctx: ctx, reader: in}, info.Size())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if e != nil || n != info.Size() {
			return errors.New("volume file changed or truncated")
		}
		if out != nil {
			if e = out.Sync(); e != nil {
				return e
			}
		}

		if syncSource {
			if e = in.Sync(); e != nil {
				return e
			}
		}
		after, e := in.Stat()
		if e != nil || !samePayload(info, after) {
			return errors.New("volume file changed during copy")
		}
		path, e := src.Lstat(rel)
		if e != nil || !samePayload(info, path) {
			return errors.New("volume file path changed")
		}
		report.Files++
		report.Bytes += n
		return ctx.Err()
	}
	if e = walk(".", 0); e != nil {
		return BackupReport{}, e
	}
	report.entries = entries
	report.ContentSHA256 = fmt.Sprintf("sha256:%x", h.Sum(nil))
	return report, nil
}
func separate(a, b string) bool {
	for _, p := range [][2]string{{a, b}, {b, a}} {
		rel, e := filepath.Rel(p[0], p[1])
		if e != nil || filepath.IsLocal(rel) {
			return false
		}
	}
	return true
}

// verifyCopyReadback checks both trees against the content observed during
// copying. This detects ordinary concurrent edits and destination corruption,
// not atomic snapshots or malicious same-UID writes.
func verifyCopyReadback(ctx context.Context, src, dst *os.Root, copied BackupReport) error {
	source, e := copyPayload(ctx, src, nil)
	if e != nil || source != copied {
		return errors.New("source changed after volume copy")
	}
	destination, e := copyPayload(ctx, dst, nil)
	if e != nil || destination != copied {
		return errors.New("destination readback differs from volume copy")
	}
	return ctx.Err()
}

func publishCopy(ctx context.Context, src, base *os.Root, basePath, name, expected string, restore bool, checkSource func() error) (BackupReport, error) {
	return publishCopyChecked(ctx, src, base, basePath, name, expected, restore, checkSource, checkCopyCapacity)
}

// The production wrapper always uses an anchored filesystem observation;
// the injected checker is private and exists for deterministic refusal tests.
func publishCopyChecked(ctx context.Context, src, base *os.Root, basePath, name, expected string, restore bool, checkSource func() error, capacity func(*os.File, BackupReport, bool) error) (report BackupReport, err error) {
	if ctx == nil || checkSource == nil || capacity == nil {
		return report, errors.New("source identity check required")
	}
	if e := checkSource(); e != nil {
		return report, e
	}
	if !validID.MatchString(name) {
		return report, errors.New("invalid publication name")
	}
	if _, e := base.Lstat(name); !os.IsNotExist(e) {
		return report, errors.New("publication target exists or is uncertain")
	}
	// Observe the entire source before allocating any destination entry.
	original, e := copyPayload(ctx, src, nil)
	if e != nil {
		return report, e
	}
	if expected != "" && original.ContentSHA256 != expected {
		return report, errors.New("backup content pin mismatch")
	}
	parent, e := base.Open(".")
	if e != nil {
		return report, e
	}
	defer parent.Close()
	if e = checkAttachmentStore(base, basePath); e != nil {
		return report, e
	}
	if e = capacity(parent, original, false); e != nil {
		return report, e
	}
	if e = ctx.Err(); e != nil {
		return report, e
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return report, e
	}
	stage := fmt.Sprintf(".gc-copy-%x", nonce[:])
	if e := base.Mkdir(stage, 0700); e != nil {
		return report, e
	}
	before, e := base.Lstat(stage)
	if e != nil {
		return report, e
	}
	keep := false
	defer func() {
		if !keep {
			current, e := base.Lstat(stage)
			if e != nil || !os.SameFile(before, current) {
				err = errors.Join(err, errors.New("new volume tree identity changed; review required"))
				return
			}
			err = errors.Join(err, base.RemoveAll(stage))
		}
	}()
	// Persist the staging directory entry before copying any payload. A
	// killed writer leaves a reserved non-volume name for manual review.
	if e = parent.Sync(); e != nil {
		return report, e
	}
	dst, e := base.OpenRoot(stage)
	if e != nil {
		return report, e
	}
	defer dst.Close()
	actual, e := dst.Stat(".")
	if e != nil || !os.SameFile(before, actual) {
		return report, errors.New("new volume tree changed")
	}
	bm, e := rootMount(base)
	if e != nil {
		return report, e
	}
	dm, e := rootMount(dst)
	if e != nil || bm != dm {
		return report, errors.New("new volume root mount changed")
	}
	report, e = copyPayload(ctx, src, dst)
	if e != nil {
		return BackupReport{}, e
	}
	if report != original {
		return BackupReport{}, errors.New("source changed after capacity preflight")
	}
	if e = verifyCopyReadback(ctx, src, dst, report); e != nil {
		return BackupReport{}, e
	}
	if e = checkSource(); e != nil {
		return BackupReport{}, e
	}
	baseInfo, e := base.Stat(".")
	if e != nil {
		return BackupReport{}, e
	}
	current, e := os.Lstat(basePath)
	if e != nil || !privateDir(current) || !os.SameFile(baseInfo, current) {
		return BackupReport{}, errors.New("volume parent changed")
	}
	current, e = base.Lstat(stage)
	observed, anchorErr := dst.Stat(".")
	if e != nil || anchorErr != nil || !privateDir(current) || !samePayload(observed, current) || !os.SameFile(before, current) {
		return BackupReport{}, errors.New("volume tree changed")
	}
	if e = parent.Sync(); e != nil {
		return BackupReport{}, e
	}
	if e = ctx.Err(); e != nil {
		return BackupReport{}, e
	}
	// Recheck the minimum reserve before publication. This is an
	// advisory observation, not an allocation or quota guarantee.
	if e = capacity(parent, original, true); e != nil {
		return BackupReport{}, e
	}
	if e = ctx.Err(); e != nil {
		return BackupReport{}, e
	}
	// Rename the fully checked tree in the same anchored directory,
	// atomically refusing all existing destinations, including empty dirs.
	if e = atomicpublish.RenameNoReplace(parent, stage, name); e != nil {
		return BackupReport{}, errors.Join(errors.New("atomic no-replace publication refused"), e)
	}
	// Once published never remove the final tree on an uncertain sync.
	keep = true
	if e = parent.Sync(); e != nil {
		return BackupReport{}, errors.New("publication durability uncertain; preserve destination and review")
	}
	current, e = base.Lstat(name)
	if e != nil || !privateDir(current) || !os.SameFile(before, current) {
		return BackupReport{}, errors.New("published volume identity uncertain; preserve evidence")
	}
	current, e = os.Lstat(basePath)
	if e != nil || !privateDir(current) || !os.SameFile(baseInfo, current) {
		return BackupReport{}, errors.New("publication parent identity uncertain; preserve evidence")
	}
	if e = ctx.Err(); e != nil {
		return BackupReport{}, e
	}
	report.Directory = filepath.Join(basePath, name)
	report.Restored = restore
	return report, nil
}
func Backup(ctx context.Context, store, id, parent string) (BackupReport, error) {
	if ctx == nil || !validID.MatchString(id) || !separate(store, parent) {
		return BackupReport{}, errors.New("separate private backup parent and volume required")
	}
	r, e := open(store)
	if e != nil {
		return BackupReport{}, e
	}
	defer r.Close()
	dest, e := open(parent)
	if e != nil {
		return BackupReport{}, e
	}
	defer dest.Close()
	unlock, e := lockCopyParents(ctx, r, dest)
	if e != nil {
		return BackupReport{}, e
	}
	defer unlock()
	if e = requireNoAttachment(dest); e != nil {
		return BackupReport{}, e
	}
	if e = requireNoAttachment(r); e != nil {
		return BackupReport{}, e
	}
	before, e := r.Lstat(id)
	if e != nil || !privateDir(before) {
		return BackupReport{}, errors.New("invalid source volume")
	}
	source, e := r.OpenRoot(id)
	if e != nil {
		return BackupReport{}, e
	}
	defer source.Close()
	actual, e := source.Stat(".")
	if e != nil || !os.SameFile(before, actual) {
		return BackupReport{}, errors.New("source volume changed")
	}
	rm, e := rootMount(r)
	if e != nil {
		return BackupReport{}, e
	}
	sm, e := rootMount(source)
	if e != nil || rm != sm {
		return BackupReport{}, errors.New("source volume mount boundary crossed")
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return BackupReport{}, e
	}
	storeIdentity, e := r.Stat(".")
	if e != nil {
		return BackupReport{}, e
	}
	checkSource := func() error {
		current, err := os.Lstat(store)
		if err != nil || !privateDir(current) || !os.SameFile(storeIdentity, current) {
			return errors.New("source volume store changed")
		}
		current, err = r.Lstat(id)
		if err != nil || !samePayload(before, current) {
			return errors.New("source volume changed")
		}
		anchored, err := source.Stat(".")
		if err != nil || !samePayload(before, anchored) {
			return errors.New("source volume anchor changed")
		}
		return ctx.Err()
	}
	return publishCopy(ctx, source, dest, parent, fmt.Sprintf("backup-%x", nonce[:]), "", false, checkSource)
}
func Restore(ctx context.Context, store, id, backup, digest string) (BackupReport, error) {
	if ctx == nil || !validID.MatchString(id) || len(digest) != 71 || !strings.HasPrefix(digest, "sha256:") || !separate(store, backup) {
		return BackupReport{}, errors.New("separate pinned backup and fresh volume ID required")
	}
	for _, c := range digest[7:] {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return BackupReport{}, errors.New("invalid backup digest")
		}
	}
	source, e := open(backup)
	if e != nil {
		return BackupReport{}, e
	}
	defer source.Close()
	dest, e := open(store)
	if e != nil {
		return BackupReport{}, e
	}
	defer dest.Close()
	unlock, e := lockCopyParents(ctx, source, dest)
	if e != nil {
		return BackupReport{}, e
	}
	defer unlock()
	if e = requireNoAttachment(dest); e != nil {
		return BackupReport{}, e
	}
	if e = requireNoAttachment(source); e != nil {
		return BackupReport{}, e
	}
	count, e := countLocked(ctx, dest)
	if e != nil {
		return BackupReport{}, e
	}
	if count >= MaxVolumes {
		return BackupReport{}, errors.New("volume count capacity reached")
	}
	identity, e := source.Stat(".")
	if e != nil {
		return BackupReport{}, e
	}
	checkSource := func() error {
		current, err := os.Lstat(backup)
		if err != nil || !samePayload(identity, current) {
			return errors.New("backup source changed")
		}
		anchored, err := source.Stat(".")
		if err != nil || !samePayload(identity, anchored) {
			return errors.New("backup source anchor changed")
		}
		return ctx.Err()
	}
	return publishCopy(ctx, source, dest, store, id, digest, true, checkSource)
}
