package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/volume"
	"io"
	"time"
)

func volumeCommand(args []string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch {
	case (len(args) == 2 || len(args) == 3) && args[0] == "fingerprint-set":
		pin := ""
		if len(args) == 3 {
			pin = args[2]
			if pin == "" {
				return errors.New("empty digest")
			}
		}
		r, e := volume.FingerprintSet(ctx, args[1], pin)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 6 && (args[0] == "backup-set" || args[0] == "restore-set") && args[5] == "--experimental":
		r, e := volume.CopySet(ctx, args[1], args[2], args[3], args[4], args[0] == "restore-set")
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 8 && args[0] == "export-attachment" && args[7] == "--experimental":
		r, e := volume.ExportAttachment(ctx, args[1], args[2], args[3], args[4], args[5], args[6])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 7 && args[0] == "prepare-attachment" && args[6] == "--experimental":
		r, e := volume.PrepareAttachment(ctx, args[1], args[2], args[3], args[4], args[5])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 3 && args[0] == "review-attachment", len(args) == 4 && args[0] == "cancel-attachment" && args[3] == "--experimental":
		r, e := volume.ReviewAttachment(ctx, args[1], args[2], args[0] == "cancel-attachment")
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 2 && args[0] == "review-staging":
		r, e := volume.ReviewStaging(ctx, args[1])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 7 && args[0] == "recover-staged-set" && args[6] == "--experimental":
		r, e := volume.RecoverStagedSet(ctx, args[1], args[2], args[3], args[4], args[5])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 7 && args[0] == "recover-staged" && args[6] == "--experimental":
		r, e := volume.RecoverStaged(ctx, args[1], args[2], args[3], args[4], args[5])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 4 && args[0] == "review-staged":
		r, e := volume.ReviewStaged(ctx, args[1], args[2], args[3])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case (len(args) == 3 || len(args) == 4) && args[0] == "fingerprint":
		pin := ""
		if len(args) == 4 {
			pin = args[3]
			if pin == "" {
				return errors.New("empty digest")
			}
		}
		r, e := volume.Fingerprint(ctx, args[1], args[2], pin)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 3 && args[0] == "verify-backup":
		r, e := volume.VerifyBackup(ctx, args[1], args[2])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)

	case len(args) == 5 && args[0] == "backup" && args[4] == "--experimental":
		r, e := volume.Backup(ctx, args[1], args[2], args[3])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 6 && args[0] == "restore" && args[5] == "--experimental":
		r, e := volume.Restore(ctx, args[1], args[2], args[3], args[4])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)

	case len(args) == 3 && args[0] == "inspect":
		r, e := volume.Inspect(ctx, args[1], args[2])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 4 && args[0] == "create" && args[3] == "--experimental":
		r, e := volume.Create(ctx, args[1], args[2])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(r)
	case len(args) == 2 && args[0] == "count":
		n, e := volume.Count(ctx, args[1])
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]any{"count": n, "readOnly": true, "mountVerified": false})
	default:
		return errors.New("usage: volume create PRIVATE_STORE ID --experimental | inspect PRIVATE_STORE ID | count PRIVATE_STORE | verify-backup BACKUP_DIR SHA256 | review-staging PRIVATE_PARENT | review-staged PRIVATE_PARENT STAGE SHA256 | recover-staged PRIVATE_PARENT STAGE SHA256 NEW_PRIVATE_STORE NEW_ID --experimental | prepare/review/cancel-attachment (see help) | backup/restore and fingerprint-set/backup-set/restore-set (see help)")
	}
}
