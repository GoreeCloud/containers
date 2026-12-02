package volume

import (
	"errors"
	"os"
	"syscall"
)

const copyReserveBytes uint64 = 64 << 20
const copyReserveInodes uint64 = 128

// Estimate logical bytes (including sparse files copied densely), rounded
// allocation and conservative per-entry metadata. Compare in blocks to
// avoid overflowing a very large filesystem's total available byte count.
func checkCapacityBudget(st syscall.Statfs_t, r BackupReport, headroomOnly bool) error {
	block := st.Frsize
	if block <= 0 {
		block = st.Bsize
	}
	if block <= 0 || block > 1<<20 || st.Blocks == 0 || st.Bavail > st.Blocks || st.Files == 0 || st.Ffree > st.Files {
		return errors.New("destination filesystem capacity unavailable")
	}
	if r.entries < 1 || r.entries > maxBackupEntries || r.Files < 0 || r.Files > r.entries-1 || r.Bytes < 0 || r.Bytes > maxBackupBytes {
		return errors.New("invalid bounded copy inventory")
	}
	b := uint64(block)
	ceil := func(n uint64) uint64 { return n/b + uint64Bool(n%b != 0) }
	blocks := ceil(copyReserveBytes)
	inodes := copyReserveInodes
	if !headroomOnly {
		blocks += ceil(uint64(r.Bytes)) + 4*uint64(r.entries)
		inodes += uint64(r.entries)
	}
	if st.Bavail < blocks || st.Ffree < inodes {
		return errors.New("insufficient destination filesystem headroom for private copy")
	}
	return nil
}
func uint64Bool(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}
func checkCopyCapacity(parent *os.File, r BackupReport, headroomOnly bool) error {
	if parent == nil {
		return errors.New("destination descriptor required")
	}
	var st syscall.Statfs_t
	if e := syscall.Fstatfs(int(parent.Fd()), &st); e != nil {
		return errors.New("destination filesystem capacity unavailable")
	}
	return checkCapacityBudget(st, r, headroomOnly)
}
