package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageVerifyLayerGraph(t *testing.T) {
	dir := t.TempDir()
	makeLayer := func(name, member, body, target string, kind byte) []string {
		t.Helper()
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		h := &tar.Header{Name: member, Typeflag: kind, Linkname: target, Size: int64(len(body)), Mode: 0600, Format: tar.FormatUSTAR}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		source := filepath.Join(dir, name)
		if err := os.WriteFile(source, b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		pin := fmt.Sprintf("sha256:%x", sha256.Sum256(b.Bytes()))
		return []string{source, "tar", pin, fmt.Sprint(b.Len()), pin}
	}
	lower := makeLayer("one.tar", "private-fixture", "abc", "", tar.TypeReg)
	upper := makeLayer("two.tar", "alias", "", "private-fixture", tar.TypeLink)
	args := append([]string{"image", "verify-layer-graph"}, lower...)
	args = append(args, upper...)
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report["readOnly"] != true ||
		report["diffIdsVerified"] != true || report["executionAuthorized"] != false ||
		report["uniqueFileIdentities"] != float64(1) || report["sharedFilePaths"] != float64(1) ||
		report["logicalFileBytes"] != float64(6) || report["uniqueFileBytes"] != float64(3) ||
		strings.Contains(out.String(), "private-fixture") {
		t.Fatalf("unexpected graph report: %s %v", out.String(), err)
	}
	alias := filepath.Join(dir, "source-alias.tar")
	if err := os.Symlink(upper[0], alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		index int
		value string
	}{
		{7, alias}, {7, "relative.tar"}, {11, lower[2]}, {10, "01"},
	} {
		bad := append([]string(nil), args...)
		bad[tc.index] = tc.value
		out.Reset()
		if err := run(bad, &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe source or incorrect pin accepted")
		}
	}
	if os.Geteuid() != 0 {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		stage := append([]string(nil), args...)
		stage[1] = "stage-layer-graph"
		stage = append(stage, parent)
		out.Reset()
		if err := run(stage, &out); err == nil || out.Len() != 0 {
			t.Fatal("missing experimental opt-in accepted")
		}
		out.Reset()
		if err := run(append(stage, "--experimental"), &out); err != nil {
			t.Fatal(err)
		}
		report = nil
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || report["finalTreeVerified"] != true || report["executionAuthorized"] != false {
			t.Fatalf("unexpected stage report: %s %v", out.String(), err)
		}
		path, ok := report["directory"].(string)
		if !ok || filepath.Dir(path) != parent {
			t.Fatal("unexpected private graph stage")
		}
		disk := append([]string(nil), stage...)
		disk[1] = "stage-layer-graph-disk"
		out.Reset()
		if err := run(disk, &out); err == nil || out.Len() != 0 {
			t.Fatal("disk stage accepted missing opt-in")
		}
		out.Reset()
		if err := run(append(disk, "--experimental"), &out); err != nil {
			t.Fatal(err)
		}
		report = nil
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || report["diskBacked"] != true ||
			report["finalTreeVerified"] != true || report["executionAuthorized"] != false {
			t.Fatalf("unexpected disk stage report: %s %v", out.String(), err)
		}
		path, ok = report["directory"].(string)
		if !ok || filepath.Dir(path) != parent {
			t.Fatal("unexpected disk stage location")
		}
		first, err := os.Lstat(filepath.Join(path, "private-fixture"))
		if err != nil {
			t.Fatal(err)
		}
		second, err := os.Lstat(filepath.Join(path, "alias"))
		if err != nil || !os.SameFile(first, second) {
			t.Fatal("staged inode sharing missing")
		}
	}
	out.Reset()
	if err := run(args[:len(args)-1], &out); err == nil || out.Len() != 0 {
		t.Fatal("incomplete layer group accepted")
	}
}
