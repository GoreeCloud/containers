// Command gccontainers runs containers in a private, rootless engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/GoreeCloud/containers/adapters/containerd/transport"
	"github.com/GoreeCloud/containers/engine"
	"github.com/GoreeCloud/containers/lifecycle"
	"github.com/GoreeCloud/containers/logfile"
	"github.com/GoreeCloud/containers/registry"
	"github.com/GoreeCloud/containers/volume"
	"github.com/GoreeCloud/containers/workload"
)

const usage = `gccontainers runs containers without root, Docker or Podman.
Development version: do not use it for anything you cannot lose.

  gccontainers engine check             see whether this computer is ready
  gccontainers engine start|status      start or look at your private engine
  gccontainers engine stop [--force]    stop it; --force also stops containers
  gccontainers engine autostart on|off  start it when you log in, or with the
                                        computer if you may stay logged in
  gccontainers image pull NAME          download an image; NAME ends in a digest
  gccontainers image import ARCHIVE     add an image from an OCI or Docker archive
  gccontainers image list
  gccontainers image remove NAME        delete an image that no container uses
  gccontainers plan FILE                show what run would do; changes nothing
  gccontainers run FILE                 create and start the container in FILE
  gccontainers list
  gccontainers inspect NAME
  gccontainers logs NAME
  gccontainers stop NAME
  gccontainers remove NAME              delete a stopped container and its files
  gccontainers volume list
  gccontainers volume backup NAME FILE  save a volume to a new file and check it
  gccontainers volume restore NAME FILE make a new volume from a backup
  gccontainers volume key FILE          make a key for encrypted backups: FILE
                                        opens them, FILE.pub only makes them
  gccontainers volume remove NAME       delete a volume and its files, for good
  gccontainers version

A container's FILE is a JSON description. Use - for standard input, or for
standard output when making a backup.

Options, before or after the command:
  --json              print one JSON value
  --engine-dir DIR    where containerd, its shim and runc are
  --to FILE.pub       encrypt a volume backup for this public key
  --key FILE          restore an encrypted backup with this private key

A container with "restart" set to "always" or "on-failure" starts again by
itself, also when the engine does. One that you stop stays stopped until you
run it.

Exit codes: 0 done, 1 failed, 2 wrong usage, 3 the plan has problems.
`

const (
	exitFailed   = 1
	exitUsage    = 2
	exitProblems = 3
)

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func misuse(format string, a ...any) error {
	return exitError{exitUsage, fmt.Sprintf(format, a...) + "; see: gccontainers help"}
}

type app struct {
	json  bool
	force bool
	to    string // file with public keys, for a backup
	key   string // file with the private key, for a restore
	paths engine.Paths
	out   io.Writer
}

func main() {
	// The engine library reports to its own log; we return its errors instead.
	log.L.Logger.SetOutput(io.Discard)
	err := run(os.Args[1:], os.Stdout)
	if err == nil {
		return
	}
	code := exitFailed
	var e exitError
	if errors.As(err, &e) {
		code = e.code
	}
	if err.Error() != "" {
		fmt.Fprintln(os.Stderr, "gccontainers:", err)
	}
	os.Exit(code)
}

func run(args []string, out io.Writer) error {
	a := app{out: out}
	var dir string
	// Options may come before, between or after the words of a command.
	var words []string
	for {
		fs := flag.NewFlagSet("gccontainers", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&a.json, "json", a.json, "")
		fs.BoolVar(&a.force, "force", a.force, "")
		fs.StringVar(&a.to, "to", a.to, "")
		fs.StringVar(&a.key, "key", a.key, "")
		fs.StringVar(&dir, "engine-dir", dir, "")
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			words = []string{"help"}
			break
		} else if err != nil {
			return misuse("%v", err)
		}
		if args = fs.Args(); len(args) == 0 {
			break
		}
		words, args = append(words, args[0]), args[1:]
	}
	if len(words) == 0 || words[0] == "help" {
		fmt.Fprint(out, usage)
		return nil
	}
	var err error
	if a.paths, err = engine.FindPaths(dir); err != nil {
		return err
	}
	switch words[0] { // the engine's own steps; see engine/supervise.go
	case engine.CmdSupervise:
		return engine.Supervise(a.paths)
	case engine.CmdWait:
		return engine.Wait(a.paths, words[1:]...)
	case engine.CmdInside:
		return engine.Inside(a.paths)
	case engine.CmdKeep:
		return a.keep()
	case engine.CmdOut:
		return engine.Out(a.paths)
	case engine.CmdCarry:
		return engine.Carry(a.paths, words[len(words)-1])
	case engine.CmdVolume:
		return engine.VolumeStep(a.paths, words[1:])
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	command, rest := words[0], words[1:]
	if (command == "engine" || command == "image" || command == "volume") && len(rest) > 0 {
		command, rest = command+" "+rest[0], rest[1:]
	}
	want := map[string]int{
		"engine check": 0, "engine start": 0, "engine status": 0, "engine stop": 0, "engine autostart": 1, "image list": 0, "list": 0, "version": 0,
		"image pull": 1, "image import": 1, "image remove": 1, "plan": 1, "run": 1, "inspect": 1, "logs": 1, "stop": 1, "remove": 1,
		"volume list": 0, "volume remove": 1, "volume backup": 2, "volume restore": 2, "volume key": 1,
	}
	n, ok := want[command]
	if !ok {
		return misuse("unknown command %q", command)
	}
	if len(rest) != n {
		return misuse("%s takes %d argument(s), not %d", command, n, len(rest))
	}
	if a.force && command != "engine stop" {
		return misuse("--force only applies to engine stop")
	}
	if a.to != "" && command != "volume backup" {
		return misuse("--to only applies to volume backup")
	}
	if a.key != "" && command != "volume restore" {
		return misuse("--key only applies to volume restore")
	}
	switch command {
	case "inspect", "logs", "stop", "remove":
		if !workload.ValidName(rest[0]) {
			return misuse("%q is not a container name", rest[0])
		}
	case "volume backup", "volume restore", "volume remove":
		if !workload.ValidName(rest[0]) {
			return misuse("%q is not a volume name", rest[0])
		}
	case "engine autostart":
		if rest[0] != "on" && rest[0] != "off" {
			return misuse("autostart is either on or off, not %q", rest[0])
		}
	case "image pull":
		if _, err := registry.Parse(rest[0]); err != nil {
			return misuse("%v", err)
		}
	case "image remove":
		if !workload.ValidImage(rest[0]) {
			return misuse("%q is not an image name", rest[0])
		}
	}
	switch command {
	case "version":
		return a.version()
	case "engine check":
		return a.check()
	case "engine start":
		return a.start(ctx)
	case "engine status":
		return a.status(ctx)
	case "engine stop":
		return a.stopEngine(ctx)
	case "engine autostart":
		return a.autostart(rest[0] == "on")
	case "image pull":
		return a.pull(ctx, rest[0])
	case "image import":
		return a.importImage(ctx, rest[0])
	case "plan":
		return a.plan(ctx, rest[0])
	case "run":
		return a.runFile(ctx, rest[0])
	case "logs":
		return a.logs(rest[0])
	case "volume backup":
		return a.backup(ctx, rest[0], rest[1])
	case "volume restore":
		return a.restore(ctx, rest[0], rest[1])
	case "volume key":
		return a.newKey(rest[0])
	}
	return a.with(func(c *lifecycle.Client) error {
		switch command {
		case "image list":
			list, err := c.Images(ctx)
			return a.show(err, list, func() string {
				var b strings.Builder
				for _, i := range list {
					fmt.Fprintf(&b, "%s  %s\n", i.Name, i.Digest)
				}
				return orNone(b.String(), "no images\n")
			})
		case "image remove":
			return a.changing(ctx, func() error {
				changed, err := c.RemoveImage(ctx, rest[0])
				return a.show(err, map[string]any{"name": rest[0], "changed": changed}, func() string {
					if !changed {
						return "image " + rest[0] + " was already gone\n"
					}
					return "image " + rest[0] + " removed\n"
				})
			})
		case "list":
			list, err := c.List(ctx)
			return a.show(err, list, func() string {
				var b strings.Builder
				for _, x := range list {
					b.WriteString(line(x))
				}
				return orNone(b.String(), "no containers\n")
			})
		case "inspect":
			x, err := c.Inspect(ctx, rest[0])
			return a.show(err, x, func() string { return line(x) + "  log  " + x.Log + "\n" })
		case "stop":
			return a.changing(ctx, func() error {
				x, err := c.Stop(ctx, rest[0], true)
				return a.show(err, x, func() string { return line(x) })
			})
		case "volume list":
			list, err := c.ListVolumes(ctx)
			return a.show(err, list, func() string {
				var b strings.Builder
				for _, v := range list {
					fmt.Fprintf(&b, "%s  %s  %s\n", v.Name, v.Created.Local().Format("2006-01-02 15:04"), orNone(strings.Join(v.UsedBy, ", "), "not used"))
				}
				return orNone(b.String(), "no volumes\n")
			})
		case "volume remove":
			return a.changing(ctx, func() error {
				changed, err := c.RemoveVolume(ctx, rest[0])
				return a.show(err, map[string]any{"name": rest[0], "changed": changed}, func() string {
					if !changed {
						return "volume " + rest[0] + " was already gone\n"
					}
					return "volume " + rest[0] + " removed\n"
				})
			})
		default: // remove
			return a.changing(ctx, func() error {
				changed, err := c.Remove(ctx, rest[0])
				return a.show(err, map[string]any{"name": rest[0], "changed": changed}, func() string {
					if !changed {
						return rest[0] + " was already gone\n"
					}
					return rest[0] + " removed\n"
				})
			})
		}
	})
}

func orNone(s, none string) string {
	if s == "" {
		return none
	}
	return s
}

func line(x lifecycle.Container) string {
	s := fmt.Sprintf("%s  %s", x.Name, x.State)
	if x.ExitCode != nil {
		s += fmt.Sprintf(" (exit code %d)", *x.ExitCode)
	}
	if x.Waiting && x.Problem != "" {
		s += ", tries to start again but cannot: " + x.Problem
	} else if x.Waiting {
		s += ", starts again by itself"
	} else if x.Restarts > 0 && x.State == "running" {
		s += fmt.Sprintf(", started again %d time(s)", x.Restarts)
	}
	if !x.Managed {
		s += "  not created by gccontainers"
	}
	return s + "  " + x.Image + "\n"
}

func (a app) show(err error, v any, text func() string) error {
	if err != nil {
		return err
	}
	if a.json {
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	_, err = io.WriteString(a.out, text())
	return err
}

func (a app) dial() (*grpc.ClientConn, *lifecycle.Client, error) {
	conn, err := transport.Dial(a.paths.Socket(), uint32(os.Geteuid()))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, errors.New("the engine is not running; run: gccontainers engine start")
	} else if err != nil {
		return nil, nil, err
	}
	c, err := lifecycle.New(conn, lifecycle.Host{
		Log: a.paths.Log, Logger: a.paths.Logger(), Attacher: a.paths.Attacher(), Ports: a.paths.Ports(), Out: a.paths.Out(), Etc: a.paths.Etc(), Data: a.paths.Data, Volumes: a.paths.Volumes(),
	})
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, c, nil
}

func (a app) with(do func(*lifecycle.Client) error) error {
	conn, c, err := a.dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	err = do(c)
	if errors.Is(err, syscall.ECONNREFUSED) || status.Code(err) == codes.Unavailable || errdefs.IsUnavailable(err) {
		return errors.New("the engine is not answering; if it just crashed it restarts by itself, otherwise run: gccontainers engine start")
	}
	return err
}

func (a app) changing(ctx context.Context, do func() error) error {
	return engine.WithLock(ctx, a.paths, do)
}

func (a app) ready(ctx context.Context) func() error {
	return func() error {
		return a.with(func(c *lifecycle.Client) error {
			_, err := c.EngineVersion(ctx)
			return err
		})
	}
}

func (a app) version() error {
	v := "development"
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, s := range b.Settings {
			if s.Key == "vcs.revision" {
				v = "development " + s.Value
			}
		}
	}
	return a.show(nil, map[string]string{"version": v}, func() string { return "gccontainers " + v + "\n" })
}

func (a app) check() error {
	cs := a.paths.Checks()
	err := a.show(nil, map[string]any{"ready": engine.Ready(cs), "checks": cs}, func() string {
		var b strings.Builder
		for _, c := range cs {
			mark := "ok     "
			if !c.OK && c.Needed {
				mark = "PROBLEM"
			} else if !c.OK {
				mark = "note   "
			}
			fmt.Fprintf(&b, "%s  %s: %s\n", mark, c.Name, c.Detail)
			if c.Fix != "" {
				fmt.Fprintf(&b, "         fix: %s\n", c.Fix)
			}
		}
		return b.String()
	})
	if err == nil && !engine.Ready(cs) {
		return exitError{code: exitProblems}
	}
	return err
}

func (a app) start(ctx context.Context) error {
	if !engine.Active() {
		if cs := a.paths.Checks(); !engine.Ready(cs) {
			return errors.New("this computer is not ready; run: gccontainers engine check")
		}
	}
	changed, err := engine.Start(a.paths, a.ready(ctx))
	return a.show(err, map[string]any{"running": true, "changed": changed}, func() string {
		if !changed {
			return "the engine was already running\n"
		}
		return "the engine is running\n"
	})
}

func (a app) status(ctx context.Context) error {
	if !engine.Active() {
		return a.show(nil, map[string]any{"running": false, "autostart": engine.Autostart()}, func() string { return "the engine is not running\n" })
	}
	return a.with(func(c *lifecycle.Client) error {
		v, err := c.EngineVersion(ctx)
		if err != nil {
			return fmt.Errorf("the engine is running but does not answer: %w", err)
		}
		busy, err := c.Running(ctx)
		return a.show(err, map[string]any{"running": true, "containerd": v, "active": len(busy), "autostart": engine.Autostart()}, func() string {
			return fmt.Sprintf("the engine is running: containerd %s, %d active container(s)\n", v, len(busy))
		})
	})
}

// stopEngine holds the lock until the engine has ended, so that nothing starts
// again in between.
func (a app) stopEngine(ctx context.Context) error {
	if !engine.Active() {
		return a.stopped(engine.Stop())
	}
	return a.changing(ctx, func() error {
		err := a.with(func(c *lifecycle.Client) error {
			busy, err := c.Running(ctx)
			if err != nil {
				return fmt.Errorf("could not see what is running, so nothing was stopped: %w", err)
			}
			if len(busy) > 0 && !a.force {
				return fmt.Errorf("still running: %s; stop them first, or use --force", strings.Join(busy, ", "))
			}
			// Even with --force, each program first gets its chance to end
			// properly. What is still running after that ends with the engine.
			return c.StopAll(ctx)
		})
		if err != nil && !a.force {
			return err
		}
		return a.stopped(engine.Stop())
	})
}

func (a app) stopped(changed bool, err error) error {
	return a.show(err, map[string]any{"running": false, "changed": changed}, func() string {
		if !changed {
			return "the engine was not running\n"
		}
		return "the engine is stopped; images and containers are kept\n"
	})
}

func (a app) autostart(on bool) error {
	changed, err := engine.SetAutostart(a.paths, on)
	return a.show(err, map[string]any{"autostart": on, "changed": changed}, func() string {
		if !on {
			return "the engine does not start by itself\n"
		}
		s := "the engine starts when you log in\n"
		for _, c := range a.paths.Checks() {
			if c.Name == engine.Linger && c.OK {
				s = "the engine starts with this computer\n"
			} else if c.Name == engine.Linger {
				s += "to start it with this computer, run: " + c.Fix + "\n"
			}
		}
		return s
	})
}

// keep runs beside the engine for as long as that does. It starts containers
// again, and ends them properly before the engine ends.
func (a app) keep() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	k := lifecycle.NewKeeper(a.changing, func(s string) { fmt.Fprintln(os.Stderr, s) })
	for ctx.Err() == nil {
		// While the engine is starting or has just crashed there is nothing to
		// say. The next look tells.
		a.with(func(c *lifecycle.Client) error {
			if _, err := c.EngineVersion(ctx); err != nil {
				return err
			}
			return k.Watch(ctx, c)
		})
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	return a.with(func(c *lifecycle.Client) error { return c.StopAll(context.Background()) })
}

// pull does not hold the lock that changes take turns with, because a download
// can take long and must not keep anyone from stopping a container.
func (a app) pull(ctx context.Context, name string) error {
	from, err := registry.New()
	if err != nil {
		return err
	}
	live := false
	if info, err := os.Stderr.Stat(); err == nil {
		live = info.Mode()&os.ModeCharDevice != 0 && !a.json
	}
	return a.with(func(c *lifecycle.Client) error {
		got, err := c.Pull(ctx, from, name, func(p lifecycle.Progress) {
			if live {
				fmt.Fprintf(os.Stderr, "\r%s of %s  ", mib(p.Done), mib(p.Total))
			}
		})
		if live {
			fmt.Fprint(os.Stderr, "\r\x1b[K")
		}
		if errors.Is(err, context.Canceled) {
			err = errors.New("stopped; nothing was changed")
		}
		return a.show(err, got, func() string {
			if !got.Changed {
				return got.Name + "\n  already here\n"
			}
			return got.Name + "\n  downloaded " + mib(got.Bytes) + ", checked and unpacked\n"
		})
	})
}

func mib(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

// importImage does not hold the lock either, for the same reason as pull.
func (a app) importImage(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return a.with(func(c *lifecycle.Client) error {
		list, err := c.Import(ctx, f)
		return a.show(err, list, func() string {
			var b strings.Builder
			for _, i := range list {
				fmt.Fprintf(&b, "%s  %s\n", i.Name, i.Digest)
			}
			return b.String()
		})
	})
}

func read(path string) (workload.Workload, []workload.Problem, error) {
	if path == "-" {
		return workload.Read(os.Stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return workload.Workload{}, nil, err
	}
	defer f.Close()
	w, p, err := workload.Read(f)
	if err != nil {
		err = fmt.Errorf("%s: %w", path, err)
	}
	return w, p, err
}

func (a app) plan(ctx context.Context, path string) error {
	w, problems, err := read(path)
	if err != nil {
		return err
	}
	p := lifecycle.OfflinePlan(w, problems)
	if engine.Active() {
		err = a.with(func(c *lifecycle.Client) (err error) {
			p, err = c.Plan(ctx, w, problems)
			return err
		})
	}
	return a.showPlan(p, err)
}

func (a app) showPlan(p lifecycle.Plan, err error) error {
	if err = a.show(err, p, p.Text); err == nil && !p.Runnable() {
		return exitError{code: exitProblems}
	}
	return err
}

func (a app) runFile(ctx context.Context, path string) error {
	w, problems, err := read(path)
	if err != nil {
		return err
	}
	return a.with(func(c *lifecycle.Client) error {
		return a.changing(ctx, func() error {
			p, x, err := c.Run(ctx, w, problems)
			if err != nil {
				return err
			}
			if !p.Runnable() {
				return a.showPlan(p, nil)
			}
			// A program that fails at once is worth knowing about now.
			if x.State == "running" && x.Changed {
				select {
				case <-time.After(300 * time.Millisecond):
				case <-ctx.Done():
				}
				if later, err := c.Inspect(ctx, w.Name); err == nil {
					later.Changed = true
					x = later
				}
			}
			return a.show(nil, x, func() string { return line(x) })
		})
	})
}

func (a app) logs(name string) error {
	if a.json {
		return misuse("logs prints the program's own output, so --json does not apply")
	}
	err := logfile.Read(a.paths.Log(name), a.out)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no log for %s", name)
	}
	return err
}

// backup writes to a name that only becomes the real one when the finished
// file has been read back and matches its own checksum.
func (a app) backup(ctx context.Context, name, path string) error {
	var to []age.Recipient
	if a.to != "" {
		err := withFile(a.to, func(f *os.File) (err error) {
			to, err = volume.ReadPublic(f)
			return err
		})
		if err != nil {
			return err
		}
	}
	open := func(r io.Reader) (io.Reader, error) { return volume.Open(r, nil) }
	write := func(w io.Writer) (sum volume.Summary, err error) {
		err = a.locked(ctx, func(c *lifecycle.Client) error {
			if to == nil {
				sum, err = c.BackupVolume(ctx, name, w)
				return err
			}
			var sealed io.WriteCloser
			if sealed, open, err = volume.Seal(w, to); err != nil {
				return err
			}
			if sum, err = c.BackupVolume(ctx, name, sealed); err != nil {
				return err
			}
			return sealed.Close()
		})
		return sum, err
	}
	if path == "-" {
		if a.json {
			return misuse("the backup itself goes to standard output, so --json does not apply")
		}
		sum, err := write(a.out)
		if err == nil {
			fmt.Fprint(os.Stderr, described(sum, to != nil))
		}
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; a backup never replaces a file", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".unfinished-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	sum, err := write(f)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var back volume.Summary
	in, err := open(f)
	if err == nil {
		back, err = volume.Check(in)
	}
	if err == nil && back.SHA256 != sum.SHA256 {
		err = errors.New("its checksum changed")
	}
	if err != nil {
		return fmt.Errorf("the finished file did not read back correctly, so it was not kept: %w", err)
	}
	if err := volume.Name(f.Name(), path); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return a.show(nil, outcome{sum, to != nil}, func() string { return path + "  " + described(sum, to != nil) })
}

type outcome struct {
	volume.Summary
	Encrypted bool `json:"encrypted"`
}

func described(s volume.Summary, encrypted bool) string {
	t := fmt.Sprintf("%d entries, %d bytes, sha256:%s\n", s.Entries, s.Bytes, s.SHA256)
	if encrypted {
		t = "encrypted, " + t
	}
	if s.Skipped > 0 {
		t += fmt.Sprintf("note: %d sockets, pipes or devices hold no data and were left out\n", s.Skipped)
	}
	if s.Attributes > 0 {
		t += fmt.Sprintf("note: %d files have extended attributes, which are not included\n", s.Attributes)
	}
	return t
}

// newKey writes the private key first, and neither file ever replaces one:
// that could make older backups unreadable for good.
func (a app) newKey(path string) error {
	k, err := volume.NewKey()
	if err != nil {
		return err
	}
	public := path + ".pub"
	if _, err := os.Lstat(public); err == nil {
		return fmt.Errorf("%s already exists; a key never replaces a file", public)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNew(path, k.Private, 0o600); err != nil {
		return err
	}
	if err := writeNew(public, k.Public, 0o644); err != nil {
		return errors.Join(err, os.Remove(path)) // made a moment ago and never used
	}
	return a.show(nil, map[string]string{"private": path, "public": public}, func() string {
		return path + "  opens your backups. Without it nobody can read them, not even you: keep a copy somewhere safe, away from the backups\n" +
			public + "  makes them. It is not secret\n"
	})
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; a key never replaces a file", path)
	} else if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(path)
	}
	return err
}

func withFile(path string, do func(*os.File) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := do(f); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (a app) restore(ctx context.Context, name, path string) error {
	var private []byte
	if a.key != "" {
		err := withFile(a.key, func(f *os.File) (err error) {
			if i, err := f.Stat(); err == nil && i.Mode().IsRegular() && i.Mode()&0o077 != 0 {
				fmt.Fprintf(os.Stderr, "note: others on this computer may be able to read %s; to stop that, run: chmod 600 %s\n", a.key, a.key)
			}
			private, err = volume.ReadPrivate(f)
			return err
		})
		if err != nil {
			return err
		}
	}
	in := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	// Not locked: nothing is there until it is whole, and it never replaces
	// anything. A backup that is piped into this command holds the lock until
	// its last byte has been read here, so waiting for it would never end.
	return a.with(func(c *lifecycle.Client) error {
		sum, err := c.RestoreVolume(ctx, name, in, private)
		if err != nil {
			return fmt.Errorf("nothing was restored: %w", err)
		}
		return a.show(nil, outcome{sum, private != nil}, func() string { return "volume " + name + " restored: " + described(sum, private != nil) })
	})
}

func (a app) locked(ctx context.Context, do func(*lifecycle.Client) error) error {
	return a.with(func(c *lifecycle.Client) error { return a.changing(ctx, func() error { return do(c) }) })
}
