package engine

import (
	"errors"
	"os"
	"regexp"
	"strconv"
)

// NamespaceIdentity is a boot-local observation, not an authority or a
// usable namespace handle. Never serialize kernel inode identifiers.
type NamespaceIdentity struct{ inode uint64 }

var netNamespaceName = regexp.MustCompile("^net:\\[([1-9][0-9]{0,19})\\]$")

func parseNetNamespace(link string) (uint64, error) {
	m := netNamespaceName.FindStringSubmatch(link)
	if len(m) != 2 {
		return 0, errors.New("invalid network namespace identity")
	}
	n, e := strconv.ParseUint(m[1], 10, 64)
	if e != nil || n == 0 {
		return 0, errors.New("invalid network namespace inode")
	}
	return n, nil
}

// The kernel's nsfs symbolic link exposes a boot-local namespace inode.
// On delegated hosts ptrace policy may deny this read: fail closed rather
// than elevating privileges or inferring privacy from interface counts.
func observedNetNamespace(path string) (NamespaceIdentity, error) {
	link, e := os.Readlink(path)
	if e != nil {
		return NamespaceIdentity{}, errors.New("network namespace identity unavailable")
	}
	n, e := parseNetNamespace(link)
	if e != nil {
		return NamespaceIdentity{}, e
	}
	// Readlink works without opening an executable namespace descriptor.
	return NamespaceIdentity{inode: n}, nil
}
