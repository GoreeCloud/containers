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

// Reserve enough available blocks for a full spool and a full final tree,
// plus 1 GiB for other workloads. This is advisory, not a disk reservation.
const graphDiskReserve int64 = (1 << 30) + 2*MaxLayerUnpackedBytes

type graphSpool struct {
	file *os.File
	used int64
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
	if fs.Bavail < uint64((graphDiskReserve-1)/int64(fs.Bsize)+1) {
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
	return &graphSpool{file: f}, nil
}

func (s *graphSpool) capture(length int64, r io.Reader) (graphPayload, error) {
	if length < 0 || s.used < 0 || s.used > MaxLayerUnpackedBytes || length > MaxLayerUnpackedBytes-s.used {
		return graphPayload{}, errors.New("graph spool payload bound exceeded")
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
