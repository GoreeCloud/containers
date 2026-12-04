package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func receiptFixture() BoundStopReceipt {
	return BoundStopReceipt{Version: 1, ID: "fixture", JournalSHA256: "sha256:" + strings.Repeat("a", 64), StateDevice: 1, StateInode: 2, MarkerDevice: 1, MarkerInode: 3, MarkerChangeSeconds: 4, Review: BoundStopReview{ReadOnly: true, OriginalBindingRecorded: true, StoppedMetadataVerified: true, OriginalProcessAbsent: true, OriginalCgroupRecorded: true, OriginalCgroupEmpty: true, RecoveryRequired: true}}
}

func TestStopReceiptPublication(t *testing.T) {
	for _, mode := range []string{"success", "wrong-pin", "incomplete", "authorized", "cleared", "ambiguous-group", "collision", "cancelled", "stage-changed", "destination-race"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			r := receiptFixture()
			name, pin, err := stopReceiptName(r)
			if err != nil {
				t.Fatal(err)
			}
			callback := func() error { return nil }
			switch mode {
			case "wrong-pin":
				pin = "sha256:" + strings.Repeat("0", 64)
			case "incomplete":
				r.Review.OriginalCgroupRecorded = false
			case "authorized":
				r.Review.RecoveryAuthorized = true
			case "cleared":
				r.Review.JournalCleared = true
			case "ambiguous-group":
				r.Review.OriginalCgroupPathAbsent = true
			case "collision":
				if err = root.WriteFile(name, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				callback = func() error { return context.Canceled }
			case "stage-changed":
				callback = func() error {
					items, e := os.ReadDir(dir)
					if e != nil || len(items) != 1 {
						return errors.New("fixture stage missing")
					}
					return root.WriteFile(items[0].Name(), []byte("tampered"), 0600)
				}
			case "destination-race":
				callback = func() error { return root.WriteFile(name, []byte("existing"), 0600) }
			}
			err = publishStopReceipt(root, name, pin, r, callback)
			if mode == "success" {
				if err != nil {
					t.Fatal(err)
				}
				var got BoundStopReceipt
				if err = pinnedVolumeEvidence(root, name, pin, &got); err != nil || got != r {
					t.Fatal(got, err)
				}
				if err = publishStopReceipt(root, name, pin, r, nil); err == nil {
					t.Fatal("duplicate publication admitted")
				}
				return
			}
			if err == nil {
				t.Fatal("unsafe publication admitted")
			}
			raw, err := root.ReadFile(name)
			if mode == "collision" || mode == "destination-race" {
				if err != nil || string(raw) != "existing" {
					t.Fatal("destination changed", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("unexpected published receipt", err)
			}
		})
	}
}

func TestStopReceiptStageChild(t *testing.T) {
	if os.Getenv("GC_TEST_RECEIPT_CHILD") != "1" {
		return
	}
	dir := os.Getenv("GC_TEST_RECEIPT_DIR")
	if !filepath.IsAbs(dir) || filepath.Base(dir) != "receipt-fixture" {
		t.Fatal("fixture directory required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := receiptFixture()
	name, pin, err := stopReceiptName(r)
	if err != nil {
		t.Fatal(err)
	}
	err = publishStopReceipt(root, name, pin, r, func() error { os.Exit(75); return nil })
	t.Fatal("child did not terminate", err)
}

func TestStopReceiptInterruptedStage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "receipt-fixture")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStopReceiptStageChild$")
	cmd.Env = append(os.Environ(), "GC_TEST_RECEIPT_CHILD=1", "GC_TEST_RECEIPT_DIR="+dir)
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 75 {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := receiptFixture()
	name, pin, err := stopReceiptName(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = root.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("partial final receipt exists", err)
	}
	items, err := os.ReadDir(dir)
	if err != nil || len(items) != 1 || !strings.HasPrefix(items[0].Name(), "stop-review-stage-") {
		t.Fatal(items, err)
	}
	var got BoundStopReceipt
	if err = pinnedVolumeEvidence(root, items[0].Name(), pin, &got); err != nil || got != r {
		t.Fatal("stage evidence not preserved", err)
	}
	if err = publishStopReceipt(root, name, pin, r, nil); err != nil {
		t.Fatal(err)
	}
	if err = pinnedVolumeEvidence(root, name, pin, &got); err != nil || got != r {
		t.Fatal(got, err)
	}
	if err = pinnedVolumeEvidence(root, items[0].Name(), pin, &got); err != nil {
		t.Fatal("original stage changed", err)
	}
}
