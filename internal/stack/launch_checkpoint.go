package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/GoreeCloud/containers/internal/engine"
)

// A checkpoint records original bindings for a fully observed startup wave.
// It is evidence only, not recovery authority or permission to adopt a guest.
type launchCheckpoint struct {
	Version              int                               `json:"version"`
	Wave                 int                               `json:"wave"`
	PrelaunchSHA256      string                            `json:"prelaunchSHA256"`
	InitialReceiptSHA256 string                            `json:"initialReceiptSHA256"`
	PreviousSHA256       string                            `json:"previousSHA256,omitempty"`
	Bindings             map[string]engine.InstanceBinding `json:"bindings"`
}

type launchBindingObserver interface {
	CaptureBinding(context.Context, string, string) (engine.InstanceBinding, error)
	CheckBinding(context.Context, engine.InstanceBinding) (string, error)
}

type launchCheckpoints struct {
	root               *os.Root
	observer           launchBindingObserver
	prelaunch, initial string
	ids, dirs          map[string]string
	pins               []string
	records            [][]byte
	identities         []os.FileInfo
	bindings           map[string]engine.InstanceBinding
}

func launchCheckpointName(w int) string { return fmt.Sprintf("launch-wave-%d.json", w) }

func (c *launchCheckpoints) verify(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, _, err := readPrivateRecord(c.root, "receipt.json", 64<<10)
	if err != nil || digestBytes(raw) != c.initial {
		return errors.New("initial launch receipt changed")
	}
	raw, _, err = readPrivateRecord(c.root, "prelaunch.json", 4096)
	if err != nil || digestBytes(raw) != c.prelaunch {
		return errors.New("prelaunch identity record changed")
	}
	raw, _, err = readPrivateRecord(c.root, "launch-intent", 128)
	if err != nil || string(raw) != c.prelaunch+"\n" {
		return errors.New("launch intent changed")
	}
	for i, want := range c.records {
		got, identity, err := readPrivateRecord(c.root, launchCheckpointName(i+1), 64<<10)
		if err != nil || !bytes.Equal(got, want) || !samePrivateRecord(c.identities[i], identity) {
			return errors.New("launch checkpoint changed")
		}
	}
	for _, b := range c.bindings {
		state, err := c.observer.CheckBinding(ctx, b)
		if err != nil || state != "running" {
			return errors.New("original launch binding no longer running")
		}
	}
	return ctx.Err()
}

func (c *launchCheckpoints) capture(ctx context.Context, ev exerciseEvent) error {
	if ev.Phase != "running-observed" || ev.Wave != len(c.pins) || ev.Wave < 0 || ev.Wave >= 4 || len(ev.IDs) < 1 || len(ev.IDs) > 4 {
		return errors.New("invalid launch checkpoint wave")
	}
	if err := c.verify(ctx); err != nil {
		return err
	}
	rec := launchCheckpoint{Version: 1, Wave: ev.Wave, PrelaunchSHA256: c.prelaunch, InitialReceiptSHA256: c.initial, Bindings: map[string]engine.InstanceBinding{}}
	if len(c.pins) > 0 {
		rec.PreviousSHA256 = c.pins[len(c.pins)-1]
	}
	for _, id := range ev.IDs {
		if c.ids[id] == "" || c.dirs[id] == "" || c.bindings[id].ID != "" || rec.Bindings[id].ID != "" {
			return errors.New("invalid or duplicate launch binding")
		}
		b, err := c.observer.CaptureBinding(ctx, c.ids[id], c.dirs[id])
		if err != nil || b.ID != c.ids[id] || b.Bundle != c.dirs[id] || b.ProcessPID <= 0 || b.MetadataInode == 0 || !imagePattern.MatchString(b.BootSHA256) || !imagePattern.MatchString(b.ProcessSHA256) {
			return errors.New("original running binding not verified")
		}
		rec.Bindings[id] = b
	}
	if err := c.verify(ctx); err != nil {
		return err
	}
	for _, b := range rec.Bindings {
		state, err := c.observer.CheckBinding(ctx, b)
		if err != nil || state != "running" {
			return errors.New("new wave binding changed")
		}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	name := launchCheckpointName(ev.Wave + 1)
	if err = writePrelaunchRecord(c.root, name, raw); err != nil {
		return err
	}
	got, identity, err := readPrivateRecord(c.root, name, 64<<10)
	if err != nil || !bytes.Equal(raw, got) {
		return errors.New("launch checkpoint readback failed")
	}
	c.records = append(c.records, raw)
	c.identities = append(c.identities, identity)
	c.pins = append(c.pins, digestBytes(raw))
	for id, b := range rec.Bindings {
		c.bindings[id] = b
	}
	return c.verify(ctx)
}
