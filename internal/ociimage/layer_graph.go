package ociimage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LayerGraphReport describes a restricted abstract filesystem, not a physical
// rootfs, runtime attestation, actual disk usage or extraction permission.
type LayerGraphReport struct {
	Layers                   int   `json:"layers"`
	Directories              int   `json:"directories"`
	RegularPaths             int   `json:"regularPaths"`
	SymbolicLinks            int   `json:"symbolicLinks"`
	UniqueFileIdentities     int   `json:"uniqueFileIdentities"`
	SharedFilePaths          int   `json:"sharedFilePaths"`
	LogicalFileBytes         int64 `json:"logicalFileBytes"`
	UniqueFileBytes          int64 `json:"uniqueFileBytes"`
	WhiteoutMarkers          int   `json:"whiteoutMarkers"`
	RemovedPaths             int   `json:"removedPaths"`
	ReplacedPaths            int   `json:"replacedPaths"`
	ReadOnly                 bool  `json:"readOnly"`
	DescriptorPinsVerified   bool  `json:"descriptorPinsVerified"`
	DiffIDsVerified          bool  `json:"diffIdsVerified"`
	SourceProvenanceVerified bool  `json:"sourceProvenanceVerified"`
	ExtractionAuthorized     bool  `json:"extractionAuthorized"`
	ExecutionAuthorized      bool  `json:"executionAuthorized"`
}

type graphNode struct {
	kind      byte
	inode     int
	size      int64
	target    string
	rawTarget string
	payload   graphPayload
}

type graphEntry struct {
	name string
	node graphNode
}

// VerifyLayerGraph verifies one to eight ordered raw/gzip layers and computes
// a confined logical graph. Paths are never returned or used for disk I/O.
// Every layer must have independent descriptor and decoded DiffID pins.
// Whiteouts affect lower entries only; regular replacement allocates a new
// abstract inode. Hardlinks bind to a verified regular path after that layer's
// regular entries have been applied. Ambiguous lower-target replacement is
// refused. Directory type changes need a whiteout. Symlinks must resolve
// directly to a regular file at every layer boundary, without chains.
func VerifyLayerGraph(ctx context.Context, layers []LayerInput) (LayerGraphReport, error) {
	return buildLayerGraph(ctx, layers, false, nil)
}

// Capture is private to final-tree staging. The smaller cumulative memory
// bound includes obsolete file payloads and is checked before allocating.
const maxGraphCaptureBytes int64 = 32 << 20

type graphPayload struct {
	data   []byte
	offset int64
	digest [32]byte
}

type graphCapture func(int64, io.Reader) (graphPayload, error)

func buildLayerGraph(ctx context.Context, layers []LayerInput, capture bool, complete func(map[string]graphNode) error) (LayerGraphReport, error) {
	var save graphCapture
	var captured int64
	if capture {
		save = func(length int64, r io.Reader) (graphPayload, error) {
			if length < 0 || length > maxGraphCaptureBytes-captured {
				return graphPayload{}, errors.New("graph staging memory bound exceeded")
			}
			captured += length
			data := make([]byte, int(length))
			if _, err := io.ReadFull(r, data); err != nil {
				return graphPayload{}, err
			}
			return graphPayload{data: data, digest: sha256.Sum256(data)}, nil
		}
	}
	return buildLayerGraphCaptured(ctx, layers, save, complete)
}

func buildLayerGraphCaptured(ctx context.Context, layers []LayerInput, save graphCapture, complete func(map[string]graphNode) error) (LayerGraphReport, error) {
	var empty LayerGraphReport
	if ctx == nil || len(layers) == 0 || len(layers) > 8 {
		return empty, errors.New("one to eight pinned graph layers required")
	}
	graph := map[string]graphNode{".": {kind: 'd'}}
	result := LayerGraphReport{ReadOnly: true}
	nextInode, totalEntries := 0, 0
	var totalPayload int64
	safeName := func(n string) bool {
		return validLayerName(n) && len(n) <= 255 && utf8.ValidString(n) && strings.IndexFunc(n, unicode.IsControl) < 0
	}
	var ensureDir func(string) error
	ensureDir = func(n string) error {
		if node, ok := graph[n]; ok {
			if node.kind != 'd' {
				return errors.New("non-directory graph ancestor")
			}
			return nil
		}
		if !safeName(n) {
			return errors.New("unsafe graph directory")
		}
		if err := ensureDir(path.Dir(n)); err != nil {
			return err
		}
		if len(graph) >= MaxLayerEntries {
			return errors.New("graph node quota exceeded")
		}
		graph[n] = graphNode{kind: 'd'}
		return nil
	}
	checkAncestors := func(n string) error {
		for p := path.Dir(n); ; p = path.Dir(p) {
			if node, ok := graph[p]; ok && node.kind != 'd' {
				return errors.New("graph path crosses a non-directory ancestor")
			}
			if p == "." {
				return nil
			}
		}
	}
	for _, l := range layers {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if l.Reader == nil || l.Size <= 0 || l.Size > MaxLayerCompressedBytes ||
			!digestPattern.MatchString(l.Digest) || !digestPattern.MatchString(l.DiffID) {
			return empty, errors.New("invalid graph layer pins")
		}
		entries := []graphEntry{}
		markers := []whiteoutMarker{}
		links := []layerLink{}
		tracked := &trackedLayerReader{input: l.Reader, hash: sha256.New()}
		decoded := sha256.New()
		report, err := inspectLayerGraphPolicy(ctx, tracked, l.Media, func(n string, dir bool, length int64, r io.Reader) error {
			if !safeName(n) {
				return errors.New("unsafe graph entry")
			}
			node := graphNode{kind: 'd'}
			if !dir {
				node = graphNode{kind: 'f', size: length}
				if save != nil {
					payload, err := save(length, r)
					if err != nil {
						return err
					}
					node.payload = payload
				} else if _, err := io.CopyN(io.Discard, r, length); err != nil {
					return err
				}
			}
			entries = append(entries, graphEntry{n, node})
			return nil
		}, decoded, func(n string) error {
			if !safeName(n) {
				return errors.New("unsafe graph whiteout")
			}
			m, err := parseWhiteout(n)
			if err != nil {
				return err
			}
			markers = append(markers, m)
			return nil
		}, func(pending []layerLink) error {
			links = pending
			return nil
		}, true)
		if err != nil {
			return empty, err
		}
		if tracked.bytes != l.Size || fmt.Sprintf("sha256:%x", tracked.hash.Sum(nil)) != l.Digest ||
			fmt.Sprintf("sha256:%x", decoded.Sum(nil)) != l.DiffID {
			return empty, errors.New("graph layer descriptor or DiffID mismatch")
		}
		totalEntries += report.FileCount + report.DirectoryCount
		totalPayload += report.UnpackedBytes
		if totalEntries > MaxLayerEntries || totalPayload > MaxLayerUnpackedBytes {
			return empty, errors.New("aggregate graph quota exceeded")
		}
		// Compute all whiteout effects against the unchanged lower graph.
		removed := map[string]bool{}
		for _, m := range markers {
			if err := checkAncestors(m.target); err != nil {
				return empty, err
			}
			if old, ok := graph[m.target]; m.opaque && ok && old.kind != 'd' {
				return empty, errors.New("opaque whiteout targets non-directory")
			}
			for n := range graph {
				if n == "." {
					continue
				}
				if (!m.opaque && n == m.target) || strings.HasPrefix(n, m.target+"/") || (m.opaque && m.target == ".") {
					removed[n] = true
				}
			}
		}
		for n := range removed {
			delete(graph, n)
		}
		result.RemovedPaths += len(removed)
		result.WhiteoutMarkers += len(markers)
		replaced := map[string]bool{}
		for _, e := range entries {
			if e.node.kind == 'd' {
				if err := ensureDir(e.name); err != nil {
					return empty, err
				}
				continue
			}
			if err := ensureDir(path.Dir(e.name)); err != nil {
				return empty, err
			}
			if old, ok := graph[e.name]; ok {
				if old.kind != 'f' && old.kind != 'h' {
					return empty, errors.New("graph type replacement requires whiteout")
				}
				replaced[e.name] = true
				result.ReplacedPaths++
			} else if len(graph) >= MaxLayerEntries {
				return empty, errors.New("graph node quota exceeded")
			}
			nextInode++
			e.node.inode = nextInode
			graph[e.name] = e.node
		}
		for _, link := range links {
			if err := ensureDir(path.Dir(link.name)); err != nil {
				return empty, err
			}
			if _, ok := graph[link.name]; ok || len(graph) >= MaxLayerEntries {
				return empty, errors.New("graph link destination collision or quota")
			}
			if link.symbolic {
				graph[link.name] = graphNode{kind: 's', target: link.resolved, rawTarget: link.target}
				continue
			}
			if err := checkAncestors(link.resolved); err != nil {
				return empty, err
			}
			target, ok := graph[link.resolved]
			if !ok || target.kind != 'f' || replaced[link.resolved] {
				return empty, errors.New("ambiguous or unsupported hardlink graph target")
			}
			graph[link.name] = graphNode{kind: 'h', inode: target.inode, size: target.size, payload: target.payload}
		}
		for _, n := range graph {
			if n.kind != 's' {
				continue
			}
			if err := checkAncestors(n.target); err != nil {
				return empty, err
			}
			target, ok := graph[n.target]
			if !ok || (target.kind != 'f' && target.kind != 'h') {
				return empty, errors.New("dangling or chained symbolic link at layer boundary")
			}
		}
		result.Layers++
	}
	inodes := map[int]int64{}
	for name, node := range graph {
		switch node.kind {
		case 'd':
			if name != "." {
				result.Directories++
			}
		case 'f', 'h':
			result.RegularPaths++
			result.LogicalFileBytes += node.size
			inodes[node.inode] = node.size
		case 's':
			result.SymbolicLinks++
		}
	}
	result.UniqueFileIdentities = len(inodes)
	result.SharedFilePaths = result.RegularPaths - len(inodes)
	for _, size := range inodes {
		result.UniqueFileBytes += size
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if complete != nil {
		if err := complete(graph); err != nil {
			return empty, err
		}
	}
	result.DescriptorPinsVerified = true
	result.DiffIDsVerified = true
	return result, nil
}
