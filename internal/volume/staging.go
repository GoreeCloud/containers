package volume

import (
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"sort"
	"syscall"
)

var stagePattern = regexp.MustCompile("^[.]gc-copy-[0-9a-f]{32}$")

type StagingReport struct {
	ReadOnly                      bool `json:"readOnly"`
	PublishedDirectories          int  `json:"publishedDirectories"`
	InterruptedStagingDirectories int  `json:"interruptedStagingDirectories"`
	ReviewRequired                bool `json:"reviewRequired"`
	PublicationAuthorized         bool `json:"publicationAuthorized"`
	CleanupAuthorized             bool `json:"cleanupAuthorized"`
}
type stagedEntry struct {
	name string
	info os.FileInfo
}

func scanStages(ctx context.Context, r *os.Root) ([]stagedEntry, error) {
	f, e := r.Open(".")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	names, e := f.Readdirnames(MaxVolumes + 65)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > MaxVolumes+64 {
		return nil, errors.New("staging inventory bound exceeded")
	}
	sort.Strings(names)
	entries := make([]stagedEntry, 0, len(names))
	parentMount, e := rootMount(r)
	if e != nil {
		return nil, e
	}
	staged, published := 0, 0
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		switch {
		case stagePattern.MatchString(name):
			staged++
		case validID.MatchString(name):
			published++
		default:
			return nil, errors.New("unrecognized copy-parent entry")
		}
		if staged > 64 || published > MaxVolumes {
			return nil, errors.New("copy-parent inventory bound exceeded")
		}
		i, e := r.Lstat(name)
		if e != nil || !privateDir(i) {
			return nil, errors.New("unsafe copy-parent entry")
		}
		anchor, e := r.OpenRoot(name)
		if e != nil {
			return nil, e
		}
		actual, statErr := anchor.Stat(".")
		childMount, mountErr := rootMount(anchor)
		anchor.Close()
		if statErr != nil || mountErr != nil || !samePayload(i, actual) || childMount != parentMount {
			return nil, errors.New("copy-parent entry identity or mount changed")
		}
		entries = append(entries, stagedEntry{name, i})
	}
	return entries, ctx.Err()
}
func sameStageScan(a, b []stagedEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if a[k].name != b[k].name || !samePayload(a[k].info, b[k].info) {
			return false
		}
	}
	return true
}

// ReviewStaging exposes aggregate observations only. A cooperating writer
// must have released its exclusive parent lock before a stable review.
func ReviewStaging(ctx context.Context, parent string) (StagingReport, error) {
	var empty StagingReport
	if ctx == nil {
		return empty, errors.New("context required")
	}
	r, e := open(parent)
	if e != nil {
		return empty, e
	}
	defer r.Close()
	lock, e := lockStore(ctx, r, syscall.LOCK_SH)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	before, e := r.Stat(".")
	if e != nil {
		return empty, e
	}
	a, e := scanStages(ctx, r)
	if e != nil {
		return empty, e
	}
	b, e := scanStages(ctx, r)
	if e != nil || !sameStageScan(a, b) {
		return empty, errors.New("copy-parent inventory changed")
	}
	current, e := os.Lstat(parent)
	if e != nil || !samePayload(before, current) {
		return empty, errors.New("copy-parent identity changed")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	result := StagingReport{ReadOnly: true}
	for _, entry := range a {
		if stagePattern.MatchString(entry.name) {
			result.InterruptedStagingDirectories++
		} else {
			result.PublishedDirectories++
		}
	}
	result.ReviewRequired = result.InterruptedStagingDirectories > 0
	return result, nil
}

type StagedVerification struct {
	ReadOnly              bool   `json:"readOnly"`
	ContentSHA256         string `json:"contentSHA256"`
	Files                 int    `json:"files"`
	Bytes                 int64  `json:"bytes"`
	ExpectedDigestMatches bool   `json:"expectedDigestMatches"`
	ReviewRequired        bool   `json:"reviewRequired"`
	PublicationAuthorized bool   `json:"publicationAuthorized"`
	CleanupAuthorized     bool   `json:"cleanupAuthorized"`
}

// ReviewStaged checks a deliberately selected stage against an independent
// content pin without admitting its name to any ordinary storage operation.
func ReviewStaged(ctx context.Context, parent, stage, pin string) (StagedVerification, error) {
	var empty StagedVerification
	if ctx == nil || !stagePattern.MatchString(stage) || !validPin(pin) {
		return empty, errors.New("exact staging name and independent digest required")
	}
	r, e := open(parent)
	if e != nil {
		return empty, e
	}
	defer r.Close()
	lock, e := lockStore(ctx, r, syscall.LOCK_SH)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	p, e := r.Stat(".")
	if e != nil {
		return empty, e
	}
	before, e := r.Lstat(stage)
	if e != nil || !privateDir(before) {
		return empty, errors.New("private staging directory required")
	}
	src, e := r.OpenRoot(stage)
	if e != nil {
		return empty, e
	}
	defer src.Close()
	initial, e := src.Stat(".")
	if e != nil || !samePayload(before, initial) {
		return empty, errors.New("staging identity changed")
	}
	pm, e := rootMount(r)
	if e != nil {
		return empty, e
	}
	sm, e := rootMount(src)
	if e != nil || pm != sm {
		return empty, errors.New("staging mount boundary crossed")
	}
	a, e := copyPayload(ctx, src, nil)
	if e != nil {
		return empty, e
	}
	b, e := copyPayload(ctx, src, nil)
	if e != nil || a != b {
		return empty, errors.New("staged content changed")
	}
	current, e := r.Lstat(stage)
	if e != nil || !samePayload(before, current) {
		return empty, errors.New("staging revision changed")
	}
	current, e = os.Lstat(parent)
	if e != nil || !samePayload(p, current) {
		return empty, errors.New("staging parent changed")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if a.ContentSHA256 != pin {
		return empty, errors.New("staged content pin mismatch")
	}
	return StagedVerification{ReadOnly: true, ContentSHA256: a.ContentSHA256, Files: a.Files, Bytes: a.Bytes, ExpectedDigestMatches: true, ReviewRequired: true}, nil
}

// RecoverStaged exports a complete interrupted copy to a fresh volume in a
// separate private store. The independently retained digest is mandatory.
// The original stage is evidence: never rename, consume, or delete it.
func RecoverStaged(ctx context.Context, parent, stage, pin, destination, id string) (BackupReport, error) {
	r, e := recoverStaged(ctx, parent, stage, pin, destination, id, false)
	return r.BackupReport, e
}
func RecoverStagedSet(ctx context.Context, parent, stage, pin, destination, id string) (VolumeSetReport, error) {
	return recoverStaged(ctx, parent, stage, pin, destination, id, true)
}
func recoverStaged(ctx context.Context, parent, stage, pin, destination, id string, whole bool) (VolumeSetReport, error) {
	var empty VolumeSetReport
	if ctx == nil || !stagePattern.MatchString(stage) || !validPin(pin) || !validID.MatchString(id) || !separate(parent, destination) {
		return empty, errors.New("exact stage, independent digest and separate fresh destination required")
	}
	source, e := open(parent)
	if e != nil {
		return empty, e
	}
	defer source.Close()
	dest, e := open(destination)
	if e != nil {
		return empty, e
	}
	defer dest.Close()
	unlock, e := lockCopyParents(ctx, source, dest)
	if e != nil {
		return empty, e
	}
	defer unlock()
	if e = requireNoAttachment(source); e != nil {
		return empty, e
	}
	if e = requireNoAttachment(dest); e != nil {
		return empty, e
	}
	n, e := countLocked(ctx, dest)
	if e != nil || n >= MaxVolumes {
		return empty, errors.New("recovery destination unavailable or full")
	}
	// Refuse ambiguous parent inventory and cross-mount stage directories.
	if _, e = scanStages(ctx, source); e != nil {
		return empty, e
	}
	parentInfo, e := source.Stat(".")
	if e != nil {
		return empty, e
	}
	before, e := source.Lstat(stage)
	if e != nil || !privateDir(before) {
		return empty, errors.New("private stage required")
	}
	payload, e := source.OpenRoot(stage)
	if e != nil {
		return empty, e
	}
	defer payload.Close()
	pm, e := rootMount(source)
	if e != nil {
		return empty, e
	}
	sm, e := rootMount(payload)
	if e != nil || pm != sm {
		return empty, errors.New("stage mount boundary crossed")
	}
	count := 0
	if whole {
		count, e = countLocked(ctx, payload)
		if e != nil || count == 0 {
			return empty, errors.New("complete nonempty staged volume set required")
		}
	}
	check := func() error {
		if whole {
			n, err := countLocked(ctx, payload)
			if err != nil || n != count {
				return errors.New("staged set inventory changed")
			}
		}
		if e := requireNoAttachment(source); e != nil {
			return e
		}
		if e := checkAttachmentStore(source, parent); e != nil {
			return e
		}
		current, e := source.Stat(".")
		if e != nil || !samePayload(parentInfo, current) {
			return errors.New("stage parent changed")
		}
		current, e = source.Lstat(stage)
		if e != nil || !samePayload(before, current) {
			return errors.New("stage identity changed")
		}
		anchored, e := payload.Stat(".")
		if e != nil || !samePayload(before, anchored) {
			return errors.New("stage anchor changed")
		}
		return ctx.Err()
	}
	r, e := publishCopy(ctx, payload, dest, destination, id, pin, true, check)
	if e != nil {
		return empty, e
	}
	return VolumeSetReport{BackupReport: r, VolumeCount: count, DigestMatches: true, WholeStoreCopy: whole}, nil
}
