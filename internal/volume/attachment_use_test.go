package volume

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReservedUseDurabilityAndExclusion(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nonroot")
	}
	for _, mode := range []string{"success", "failure", "wrong-final", "completion-failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			store, expected, run := t.TempDir(), t.TempDir(), t.TempDir()
			for _, p := range []string{store, expected, run} {
				if e := os.Chmod(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			for _, p := range []string{store, expected} {
				if _, e := Create(ctx, p, "data"); e != nil {
					t.Fatal(e)
				}
			}
			initial, e := Fingerprint(ctx, store, "data", "")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(expected, "data", "payload"), []byte("new"), 0600); e != nil {
				t.Fatal(e)
			}
			final, e := Fingerprint(ctx, expected, "data", "")
			if e != nil {
				t.Fatal(e)
			}
			plan := "sha256:" + strings.Repeat("a", 64)
			id := "gc-" + strings.Repeat("b", 40)
			reservation, e := PrepareTargetAttachment(ctx, store, "data", initial.ContentSHA256, id, plan, "/data/data", "rw")
			if e != nil {
				t.Fatal(e)
			}
			desc := []byte("private use evidence")
			if e = os.WriteFile(filepath.Join(run, "use.json"), desc, 0600); e != nil {
				t.Fatal(e)
			}
			pin := final.ContentSHA256
			if mode == "wrong-final" {
				pin = initial.ContentSHA256
			}
			c := UseContract{Store: store, VolumeID: "data", ReservationSHA256: reservation.ReservationSHA256, InstanceID: id, PlanSHA256: plan, Target: "/data/data", Mode: "rw", FinalSHA256: pin, UseDirectory: run, UseSHA256: attachmentDigest(desc)}
			called := 0
			execute := func(path string, check func() error) error {
				called++
				if e := check(); e != nil {
					return e
				}
				if _, e := os.Stat(filepath.Join(store, attachmentUseMarker)); e != nil {
					return e
				}
				if mode == "failure" {
					return errors.New("synthetic interrupted runtime")
				}
				return os.WriteFile(filepath.Join(path, "payload"), []byte("new"), 0600)
			}
			completed := 0
			complete := func(v UseReport) error {
				completed++
				if v.ReservationReleased || !v.RuntimeCleanupVerified || v.FinalSHA256 != final.ContentSHA256 {
					return errors.New("wrong completion")
				}
				if mode == "completion-failure" {
					return errors.New("simulated evidence write failure")
				}
				return nil
			}
			r, e := WithReservedUse(ctx, c, execute, complete)
			if called != 1 {
				t.Fatal("executor not called", e)
			}
			if mode == "success" {
				if e != nil || !r.ReservationReleased || r.RecoveryReviewRequired || completed != 1 {
					t.Fatal(r, e)
				}
				if _, e = Fingerprint(ctx, store, "data", final.ContentSHA256); e != nil {
					t.Fatal(e)
				}
			} else {
				if e == nil || r.ReservationReleased || !r.RecoveryReviewRequired {
					t.Fatal(r, e)
				}
				if _, e = ReviewTargetAttachment(ctx, store, c.ReservationSHA256, id, plan, "data", c.Target, "rw", true); e == nil {
					t.Fatal("uncertain use cancelled")
				}
				if _, e = Fingerprint(ctx, store, "data", ""); e == nil {
					t.Fatal("uncertain data accepted")
				}
				if _, e = WithReservedUse(ctx, c, execute, complete); e == nil || called != 1 {
					t.Fatal("use replay")
				}
				raw, e := os.ReadFile(filepath.Join(store, attachmentUseMarker))
				if e != nil {
					t.Fatal(e)
				}
				usePin := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
				review, e := ReviewInterruptedUse(ctx, store, run, usePin)
				if e != nil || !review.ReadOnly || !review.ReservationVerified || !review.DescriptorVerified || !review.VolumeIdentityVerified || !review.OwnerIsCaller || review.RuntimeAbsenceVerified || review.PayloadVerified || !review.RecoveryReviewRequired || review.ReleaseAuthorized {
					t.Fatal(review, e)
				}
				if _, e = ReviewInterruptedUse(ctx, store, run, initial.ContentSHA256); e == nil {
					t.Fatal("wrong review pin accepted")
				}
				after, e := os.ReadFile(filepath.Join(store, attachmentUseMarker))
				if e != nil || string(raw) != string(after) {
					t.Fatal("review changed use intent")
				}

				checks, writes := 0, 0
				verify := func(got UseContract) error {
					checks++
					if got != c || mode == "failure" {
						return errors.New("runtime cleanup not verified")
					}
					return nil
				}
				record := func(got UseContract, v UseRecoveryReport) error {
					writes++
					if got != c || !v.RuntimeCleanupVerified || v.ReservationReleased || v.FinalSHA256 != final.ContentSHA256 {
						return errors.New("wrong recovery evidence")
					}
					return nil
				}
				if _, e = RecoverCompletedUse(ctx, store, run, initial.ContentSHA256, final.ContentSHA256, verify, record); e == nil || checks != 0 {
					t.Fatal("wrong use pin accepted")
				}
				if _, e = RecoverCompletedUse(ctx, store, run, usePin, "sha256:"+strings.Repeat("0", 64), verify, record); e == nil || writes != 0 {
					t.Fatal("wrong data accepted")
				}
				result, e := RecoverCompletedUse(ctx, store, run, usePin, final.ContentSHA256, verify, record)
				if mode == "failure" {
					if e == nil || result.ReservationReleased || writes != 0 {
						t.Fatal("uncertain runtime accepted")
					}
				} else {
					if e != nil || !result.ReservationReleased || result.RecoveryReviewRequired || writes != 1 {
						t.Fatal(result, e)
					}
					if _, e = Fingerprint(ctx, store, "data", final.ContentSHA256); e != nil {
						t.Fatal(e)
					}
					if _, e = RecoverCompletedUse(ctx, store, run, usePin, final.ContentSHA256, verify, record); e == nil || writes != 1 {
						t.Fatal("recovery replay")
					}
				}

			}
		})
	}
}
