package ociimage

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// Keep 1 GiB for other workloads and 64 MiB for filesystem metadata and
// allocation rounding. Capacity checks are advisory, not reservations.
const graphDiskReserve int64 = (1 << 30) + (64 << 20)

// graphCapacity caps available bytes before multiplying blocks, avoiding
// overflow even for very large filesystems. Each payload byte is budgeted
// twice (spool and final tree), without raising the absolute graph ceiling.
func graphCapacity(blocks uint64, blockSize int64) (int64, error) {
	if blockSize <= 0 {
		return 0, errors.New("graph spool filesystem capacity unavailable")
	}
	const full = graphDiskReserve + 2*MaxLayerUnpackedBytes
	if blocks >= uint64((full-1)/blockSize+1) {
		return MaxLayerUnpackedBytes, nil
	}
	available := int64(blocks) * blockSize
	if available <= graphDiskReserve {
		return 0, errors.New("insufficient graph spool filesystem reserve")
	}
	return (available - graphDiskReserve) / 2, nil
}

func graphAvailable(f *os.File, required int64) error {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Bsize <= 0 {
		return errors.New("graph spool filesystem capacity unavailable")
	}
	if required < 0 || required > 2*MaxLayerUnpackedBytes {
		return errors.New("invalid graph capacity request")
	}
	need := graphDiskReserve + required
	if fs.Bavail < uint64((need-1)/int64(fs.Bsize)+1) {
		return errors.New("insufficient graph spool filesystem reserve")
	}
	return nil
}

type graphSpool struct {
	file  *os.File
	used  int64
	limit int64
}

func openGraphSpool(root *os.Root) (*graphSpool, error) {
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(parent.Fd()), &fs); err != nil || fs.Bsize <= 0 {
		return nil, errors.New("graph spool filesystem capacity unavailable")
	}
	limit, err := graphCapacity(fs.Bavail, int64(fs.Bsize))
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, errors.New("insufficient graph spool filesystem reserve")
	}
	mount, err := stagedMount(parent)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	name := fmt.Sprintf(".gc-graph-spool-%x", nonce)
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	named, namedErr := root.Lstat(name)
	id, mountErr := stagedMount(f)
	if statErr != nil || namedErr != nil || mountErr != nil || id != mount ||
		!safeStagedFile(info) || !os.SameFile(info, named) {
		f.Close()
		return nil, errors.New("graph spool identity unavailable; review private parent")
	}
	// Unlink before storing any payload. The descriptor is the sole owner of
	// the spool; closing it (including process exit) releases its blocks.
	if err := root.Remove(name); err != nil {
		f.Close()
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) {
		f.Close()
		return nil, errors.New("graph spool identity changed")
	}
	st, ok := after.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 0 {
		f.Close()
		return nil, errors.New("graph spool still has a filesystem name")
	}
	return &graphSpool{file: f, limit: limit}, nil
}

func (s *graphSpool) capture(length int64, r io.Reader) (graphPayload, error) {
	if length < 0 || s.used < 0 || s.used > MaxLayerUnpackedBytes || length > MaxLayerUnpackedBytes-s.used {
		return graphPayload{}, errors.New("graph spool payload bound exceeded")
	}
	if s.used > s.limit || length > s.limit-s.used {
		return graphPayload{}, errors.New("adaptive graph spool capacity exceeded")
	}
	// Already captured bytes occupy disk now. Budget the new bytes twice
	// and all prior bytes once for possible final-tree representatives.
	if err := graphAvailable(s.file, s.used+2*length); err != nil {
		return graphPayload{}, err
	}
	h := sha256.New()
	offset := s.used
	n, err := io.CopyN(io.MultiWriter(s.file, h), r, length)
	if err != nil || n != length {
		return graphPayload{}, errors.Join(err, errors.New("graph spool capture incomplete"))
	}
	s.used += n
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return graphPayload{offset: offset, digest: digest}, nil
}
