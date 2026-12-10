package ociimage

import (
	"archive/tar"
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

type layerLink struct {
	name     string
	target   string
	resolved string
	symbolic bool
}

// parseLayerLink allows only direct relative targets. Leading parent steps
// on symlinks are resolved against the containing directory, never the host.
// Hardlink targets are canonical archive-root paths. The parser separately
// requires each target to be a regular file declared in the same layer.
func parseLayerLink(name, target string, kind byte) (layerLink, error) {
	invalid := func(s string) bool {
		return s == "" || len(s) > 255 || !utf8.ValidString(s) ||
			strings.Contains(s, "\\") || strings.HasPrefix(s, "/") ||
			strings.IndexFunc(s, unicode.IsControl) >= 0
	}
	if invalid(name) || invalid(target) || !validLayerName(name) ||
		(kind != tar.TypeSymlink && kind != tar.TypeLink) {
		return layerLink{}, errors.New("invalid OCI link path")
	}
	rest := target
	base := "."
	if kind == tar.TypeSymlink {
		base = path.Dir(name)
		rest = strings.TrimPrefix(rest, "./")
		for strings.HasPrefix(rest, "../") {
			if base == "." {
				return layerLink{}, errors.New("OCI symlink escapes layer root")
			}
			base = path.Dir(base)
			rest = strings.TrimPrefix(rest, "../")
		}
	}
	if !validLayerName(rest) {
		return layerLink{}, errors.New("noncanonical OCI link target")
	}
	resolved := path.Join(base, rest)
	if resolved == name || len(resolved) > 255 || !validLayerName(resolved) {
		return layerLink{}, errors.New("invalid or cyclic OCI link target")
	}
	for _, segment := range strings.Split(resolved, "/") {
		if strings.HasPrefix(segment, ".wh.") {
			return layerLink{}, errors.New("whiteout link target unsupported")
		}
	}
	return layerLink{name: name, target: target, resolved: resolved, symbolic: kind == tar.TypeSymlink}, nil
}

type VerifiedLinkLayerReport struct {
	VerifiedLayerReport
	DiffID         string `json:"diffId"`
	DiffIDVerified bool   `json:"diffIdVerified"`
}

// VerifyLayerWithLinks requires both raw/compressed and decoded exact pins.
// This validates only the restricted single-layer graph; no extraction,
// source provenance, ownership restoration, or execution is authorized.
func VerifyLayerWithLinks(ctx context.Context, input io.Reader, media, digest string, size int64, diffID string) (VerifiedLinkLayerReport, error) {
	var empty VerifiedLinkLayerReport
	if ctx == nil || input == nil || size <= 0 || size > MaxLayerCompressedBytes ||
		!digestPattern.MatchString(digest) || !digestPattern.MatchString(diffID) {
		return empty, errors.New("exact bounded layer and DiffID pins required")
	}
	checked := &trackedLayerReader{input: input, hash: sha256.New()}
	decoded := sha256.New()
	report, err := inspectLayerLinkPolicy(ctx, checked, media, nil, decoded, nil, func([]layerLink) error { return nil })
	if err != nil {
		return empty, err
	}
	if checked.bytes != size || fmt.Sprintf("sha256:%x", checked.hash.Sum(nil)) != digest ||
		fmt.Sprintf("sha256:%x", decoded.Sum(nil)) != diffID {
		return empty, errors.New("link layer descriptor or DiffID mismatch")
	}
	return VerifiedLinkLayerReport{
		VerifiedLayerReport: VerifiedLayerReport{
			ExpectedDigest: digest, CompressedBytes: checked.bytes, ExpectedDescriptorBytes: size,
			DescriptorSizeVerified: true, DigestMatches: true, ArchiveSubsetValid: true, Layer: report,
		},
		DiffID: diffID, DiffIDVerified: true,
	}, nil
}
