package ociimage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"syscall"
)

type StagedGraph struct {
	Directory               string           `json:"directory"`
	Graph                   LayerGraphReport `json:"graph"`
	FinalTreeVerified       bool             `json:"finalTreeVerified"`
	ExecutionAuthorized     bool             `json:"executionAuthorized"`
	DiskBacked              bool             `json:"diskBacked"`
	DiskPayloadLimitBytes   int64            `json:"diskPayloadLimitBytes,omitempty"`
	SpoolPayloadBytes       int64            `json:"spoolPayloadBytes,omitempty"`
	ParentAdmissionVerified bool             `json:"parentAdmissionVerified"`
}

// StageLayerGraph builds only the final verified graph in a fresh private
// directory, with one file per surviving abstract inode. No existing tree
// is modified. Incomplete output after allocation requires private review.
// The parent and sources must remain owner-controlled; this is not a hostile
// same-UID sandbox, runtime rootfs admission, or hard storage quota.
func StageLayerGraph(ctx context.Context, layers []LayerInput, parent string) (StagedGraph, error) {
	return stageLayerGraph(ctx, layers, parent, false)
}

// StageLayerGraphDisk uses an unlinked private spool on the destination
// filesystem. All payload bytes remain provisional until layer pins verify.
func StageLayerGraphDisk(ctx context.Context, layers []LayerInput, parent string) (StagedGraph, error) {
	return stageLayerGraph(ctx, layers, parent, true)
}

func stageLayerGraph(ctx context.Context, layers []LayerInput, parent string, disk bool) (StagedGraph, error) {
	var empty StagedGraph
	if ctx == nil || os.Geteuid() == 0 || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return empty, errors.New("nonroot private absolute graph parent required")
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || real != parent {
		return empty, errors.New("unsafe graph parent")
	}
	before, err := os.Lstat(parent)
	if err != nil || privateStoreInfo(before) != nil {
		return empty, errors.New("private graph parent required")
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return empty, err
	}
	defer base.Close()
	checkParent := func() error {
		current, err := os.Lstat(parent)
		if err != nil || !os.SameFile(before, current) || privateStoreInfo(current) != nil {
			return errors.New("graph parent changed")
		}
		anchored, err := base.Lstat(".")
		if err != nil || !os.SameFile(before, anchored) {
			return errors.New("graph parent anchor changed")
		}
		return ctx.Err()
	}
	if err := checkParent(); err != nil {
		return empty, err
	}
	admission, err := acquireGraphAdmission(ctx, base, before)
	if err != nil {
		return empty, err
	}
	defer admission.Close()
	if err := checkParent(); err != nil {
		return empty, err
	}
	var spool *graphSpool
	if disk {
		spool, err = openGraphSpool(base)
		if err != nil {
			return empty, err
		}
		defer spool.file.Close()
	}
	var directory string
	complete := func(graph map[string]graphNode) error {
		if err := checkParent(); err != nil {
			return err
		}
		if spool != nil {
			// Conservatively reserve every captured byte again, even
			// when some payloads will not survive in the final tree.
			if err := graphAvailable(spool.file, spool.used); err != nil {
				return err
			}
		} else {
			// The memory mode also writes a final tree. Its captured
			// cumulative payload is bounded by maxGraphCaptureBytes.
			if err := graphAvailable(admission, maxGraphCaptureBytes); err != nil {
				return err
			}
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		name := fmt.Sprintf("graph-%x", nonce)
		if err := base.Mkdir(name, 0700); err != nil {
			return err
		}
		directory = filepath.Join(parent, name)
		info, err := base.Lstat(name)
		if err != nil || privateStoreInfo(info) != nil {
			return errors.New("private graph directory unavailable")
		}
		root, err := base.OpenRoot(name)
		if err != nil {
			return err
		}
		defer root.Close()
		if err := assembleFinalGraph(ctx, root, info, graph, spool); err != nil {
			return err
		}
		if err := checkParent(); err != nil {
			return err
		}
		current, err := base.Lstat(name)
		if err != nil || !os.SameFile(info, current) || privateStoreInfo(current) != nil {
			return errors.New("graph output identity changed")
		}
		return exportSyncDir(base, ".")
	}
	var report LayerGraphReport
	if disk {
		report, err = buildLayerGraphCaptured(ctx, layers, spool.capture, complete)
		err = errors.Join(err, spool.file.Close())
	} else {
		report, err = buildLayerGraph(ctx, layers, true, complete)
	}
	if err != nil {
		if directory != "" {
			return empty, errors.Join(err, errors.New("incomplete private graph requires review; no success report"))
		}
		return empty, err
	}
	result := StagedGraph{Directory: directory, Graph: report, FinalTreeVerified: true, DiskBacked: disk, ParentAdmissionVerified: true}
	if spool != nil {
		result.DiskPayloadLimitBytes = spool.limit
		result.SpoolPayloadBytes = spool.used
	}
	return result, nil
}

func assembleFinalGraph(ctx context.Context, root *os.Root, stageInfo os.FileInfo, graph map[string]graphNode, spool *graphSpool) error {
	rf, err := root.Open(".")
	if err != nil {
		return err
	}
	actual, statErr := rf.Stat()
	mount, mountErr := stagedMount(rf)
	rf.Close()
	if statErr != nil || mountErr != nil || !os.SameFile(stageInfo, actual) {
		return errors.New("graph root identity unavailable")
	}
	dirs := map[string]os.FileInfo{".": stageInfo}
	files := map[string]os.FileInfo{}
	checkDir := func(n string) error {
		for p := n; ; p = path.Dir(p) {
			expected := dirs[p]
			observed, err := root.Lstat(p)
			if err != nil || expected == nil || !os.SameFile(expected, observed) || privateStoreInfo(observed) != nil {
				return errors.New("graph directory identity changed")
			}
			f, err := root.Open(p)
			if err != nil {
				return err
			}
			st, statErr := f.Stat()
			id, mountErr := stagedMount(f)
			f.Close()
			if statErr != nil || mountErr != nil || id != mount || !os.SameFile(observed, st) {
				return errors.New("graph directory mount changed")
			}
			if p == "." {
				return nil
			}
		}
	}
	names := make([]string, 0, len(graph))
	for n := range graph {
		if n != "." {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	// A lexical sort puts each parent before its descendants.
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if graph[n].kind != 'd' {
			continue
		}
		if err := checkDir(path.Dir(n)); err != nil {
			return err
		}
		if err := root.Mkdir(n, 0700); err != nil {
			return err
		}
		info, err := root.Lstat(n)
		if err != nil || privateStoreInfo(info) != nil {
			return errors.New("unsafe graph output directory")
		}
		dirs[n] = info
	}
	representatives := map[int]string{}
	counts := map[int]uint64{}
	links := []layerLink{}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		node := graph[n]
		if node.kind != 'f' && node.kind != 'h' {
			continue
		}
		if err := checkDir(path.Dir(n)); err != nil {
			return err
		}
		counts[node.inode]++
		if canonical, ok := representatives[node.inode]; ok {
			links = append(links, layerLink{name: n, resolved: canonical})
			continue
		}
		var source io.Reader
		if spool != nil {
			if node.payload.offset < 0 || node.size < 0 || node.payload.offset > spool.used || node.size > spool.used-node.payload.offset {
				return errors.New("missing verified spool payload")
			}
			source = io.NewSectionReader(spool.file, node.payload.offset, node.size)
		} else {
			if int64(len(node.payload.data)) != node.size {
				return errors.New("missing verified graph payload")
			}
			source = bytes.NewReader(node.payload.data)
		}
		if err := writeStagedFile(root, files, n, node.size, &layerContextReader{ctx: ctx, reader: source}); err != nil {
			return err
		}
		representatives[node.inode] = n
	}
	// The existing link helper checks the canonical file identity and link
	// count. Symlinks keep their exact raw text, including alias targets.
	for _, n := range names {
		node := graph[n]
		if node.kind == 's' {
			target := graph[node.target]
			links = append(links, layerLink{name: n, target: node.rawTarget, resolved: representatives[target.inode], symbolic: true})
		}
	}
	if err := materializeLayerLinks(ctx, root, dirs, files, links); err != nil {
		return err
	}
	// Verify the complete final tree and rehash each physical file once.
	children := map[string]int{}
	for _, n := range names {
		children[path.Dir(n)]++
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkDir(path.Dir(n)); err != nil {
			return err
		}
		node := graph[n]
		info, err := root.Lstat(n)
		if err != nil {
			return err
		}
		switch node.kind {
		case 'd':
			if err := checkDir(n); err != nil {
				return err
			}
		case 'f', 'h':
			canonical := representatives[node.inode]
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
				st.Uid != uint32(os.Geteuid()) || uint64(st.Nlink) != counts[node.inode] ||
				info.Size() != node.size || !os.SameFile(files[canonical], info) {
				return errors.New("final graph file identity mismatch")
			}
			if n == canonical {
				f, err := root.OpenFile(n, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
				if err != nil {
					return err
				}
				fd, statErr := f.Stat()
				id, mountErr := stagedMount(f)
				hash := sha256.New()
				length, readErr := io.Copy(hash, io.LimitReader(&layerContextReader{ctx: ctx, reader: f}, node.size+1))
				closeErr := f.Close()
				expected := node.payload.digest
				if statErr != nil || mountErr != nil || readErr != nil || closeErr != nil ||
					id != mount || !os.SameFile(info, fd) || length != node.size || !bytes.Equal(expected[:], hash.Sum(nil)) {
					return errors.New("final graph content or mount mismatch")
				}
			}
		case 's':
			raw, err := root.Readlink(n)
			if err != nil || info.Mode()&os.ModeSymlink == 0 || raw != node.rawTarget {
				return errors.New("final graph symbolic link mismatch")
			}
			target, err := root.Lstat(node.target)
			if err != nil || !os.SameFile(files[representatives[graph[node.target].inode]], target) {
				return errors.New("final graph symbolic target mismatch")
			}
		default:
			return errors.New("unknown graph node type")
		}
	}
	for n := range dirs {
		if err := checkDir(n); err != nil {
			return err
		}
		f, err := root.Open(n)
		if err != nil {
			return err
		}
		entries, readErr := f.ReadDir(children[n] + 1)
		if (readErr != nil && readErr != io.EOF) || len(entries) != children[n] {
			f.Close()
			return errors.New("unexpected final graph directory contents")
		}
		for _, entry := range entries {
			if _, ok := graph[path.Join(n, entry.Name())]; !ok {
				f.Close()
				return errors.New("untracked final graph entry")
			}
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}
