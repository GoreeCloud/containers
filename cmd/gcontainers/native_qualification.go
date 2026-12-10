package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/ociimage"
	"github.com/GoreeCloud/containers/internal/regularinput"
	"github.com/GoreeCloud/containers/internal/stack"
)

var nativeWorkspace = regexp.MustCompile(`^/tmp/gc-vps-canary\.[A-Za-z0-9]{8}$`)
var nativeSession = regexp.MustCompile(`^stack-exercise-[0-9]+$`)
var nativePin = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var nativeCommands = map[string]int{
	"import": 6, "start": 4, "status": 4, "stop": 5,
	"review-stop": 4, "resume-stop": 5, "review-prelaunch": 4, "cancel-prelaunch": 5,
	"review-start": 4, "finalize-start": 5, "review-cleanup": 4, "release-cleanup": 5,
}

func nativeGrammar(args []string) error {
	if len(args) < 2 || !nativeWorkspace.MatchString(args[1]) {
		return errors.New("native qualification requires a canonical private canary workspace")
	}
	action := args[0]
	if action == "review-partial" || action == "rollback-partial" {
		end := len(args)
		if action == "rollback-partial" {
			if end == 0 || args[end-1] != "--confirm-local" {
				return errCandidateScope
			}
			end--
		}
		if end < 6 || end > 7 || !nativeSession.MatchString(args[2]) {
			return errCandidateScope
		}
		for _, pin := range args[3:end] {
			if !nativePin.MatchString(pin) {
				return errCandidateScope
			}
		}
		return nil
	}
	n, ok := nativeCommands[action]
	if action == "observe" && nativeObservationPreview {
		n, ok = 4, true
	}
	if action == "stop" && len(args) == 6 && args[5] == "--observe" {
		n = 6
	}
	if !ok || len(args) != n {
		return errCandidateScope
	}
	if action == "import" {
		if args[2] != "layer" && args[2] != "imageconfig" && args[2] != "manifest" {
			return errCandidateScope
		}
		size, err := strconv.ParseInt(args[4], 10, 64)
		if !nativePin.MatchString(args[3]) || err != nil || size < 1 || size > 32<<20 || args[5] != "--confirm-local" {
			return errCandidateScope
		}
		return nil
	}
	if action == "start" {
		if !nativePin.MatchString(args[2]) || args[3] != "--confirm-local" {
			return errCandidateScope
		}
		return nil
	}
	if !nativeSession.MatchString(args[2]) || !nativePin.MatchString(args[3]) || (n >= 5 && args[4] != "--confirm-local") {
		return errCandidateScope
	}
	return nil
}

func nativePrivateDir(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return errors.New("unsafe native workspace path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("owner-private native workspace required")
	}
	return nil
}

func nativeScopeMatches(raw, workspace string) bool {
	if !nativeWorkspace.MatchString(workspace) {
		return false
	}
	suffix := strings.TrimPrefix(filepath.Base(workspace), "gc-vps-canary.")
	line := strings.TrimSuffix(raw, "\n")
	if strings.Contains(line, "\n") || !strings.HasPrefix(line, "0::/") {
		return false
	}
	path := strings.TrimPrefix(line, "0::")
	return filepath.Clean(path) == path && filepath.Base(path) == "launcher" &&
		filepath.Base(filepath.Dir(path)) == "gc-containers-canary-native-"+suffix+".scope"
}

func nativeRuntime(ctx context.Context) (string, error) {
	host, err := os.Hostname()
	if err != nil {
		return "", err
	}
	var path string
	switch host {
	case "goreecloud-vps-mesh":
		path = "/usr/local/libexec/goreecloud-containers/runc"
	case "personal-laptop-ideapad3-01":
		path = "/usr/local/bin/runc"
	default:
		return "", errors.New("native qualification host not admitted")
	}
	if err = engine.TrustedRuntimeBinary(path); err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, 8687185))
	if err != nil || n != 8687184 || fmt.Sprintf("%x", h.Sum(nil)) != "84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4" {
		return "", errors.New("native qualification runtime pin mismatch")
	}
	if err = engine.CheckInstalledRuntime(ctx, path); err != nil {
		return "", err
	}
	return path, nil
}

func nativeAdmissionPaths(ctx context.Context, w string, a stack.ExerciseAdmission) error {
	for _, in := range a.Instances {
		if in.Whiteouts || filepath.Dir(in.ConfigFile) != w || !regexp.MustCompile(`^config-[0-2][.]json$`).MatchString(filepath.Base(in.ConfigFile)) {
			return errors.New("native qualification excludes whiteouts and external config paths")
		}
		real, err := filepath.EvalSymlinks(in.ConfigFile)
		if err != nil || real != in.ConfigFile {
			return errors.New("native config path is unsafe")
		}
		if err := ociimage.ReviewPinnedNativeConfig(ctx, in.ConfigFile, in.ConfigSHA256); err != nil {
			return err
		}
	}
	return nil
}

func nativePlanAllowed(a stack.ExerciseAdmission, p stack.InstancePlan) error {
	if a.DependencyHealthHelperSHA256 != "" || a.SupervisorPolicy != nil || p.SecretReferenceCount != 0 ||
		p.InstanceCount < 1 || p.InstanceCount > 3 || len(p.StartWaves) < 1 || len(p.StartWaves) > 2 {
		return errors.New("native qualification plan exceeds supported scope")
	}
	for _, wave := range p.StartWaves {
		for _, i := range wave.Instances {
			if i.HTTPHealth != nil || i.CPUMilli < 1 || i.CPUMilli > 500 || i.MemoryBytes < 1 || i.MemoryBytes > 64<<20 {
				return errors.New("native qualification requires socket-free bounded instances")
			}
		}
	}
	return nil
}

func runNativeQualification(args []string, out io.Writer) error {
	if !nativeQualification || os.Geteuid() == 0 {
		return errCandidateScope
	}
	if err := nativeGrammar(args); err != nil {
		return err
	}
	w := args[1]
	if err := nativePrivateDir(w); err != nil {
		return err
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !nativeScopeMatches(string(raw), w) {
		return errors.New("native qualification requires matching live launcher scope")
	}
	// Force the existing kernel guard for all native entrypoints; never
	// let an environment opt-out select an unbounded mutation path.
	if err = os.Setenv("GC_REQUIRE_STAGING_SCOPE", "1"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err = engine.VerifyManagedStaging(ctx); err != nil {
		return err
	}
	binary, err := nativeRuntime(ctx)
	if err != nil {
		return err
	}
	action := args[0]
	var report any
	if action == "import" {
		root, e := os.OpenRoot(w)
		if e != nil {
			return e
		}
		defer root.Close()
		info, e := root.Lstat(args[2])
		size, _ := strconv.ParseInt(args[4], 10, 64)
		if e != nil || !info.Mode().IsRegular() || info.Size() != size {
			return errors.New("invalid pinned import input")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Mode().Perm()&0077 != 0 {
			return errors.New("private import input required")
		}
		f, e := regularinput.Open(root, args[2], info)
		if e != nil {
			return e
		}
		defer f.Close()
		store, e := ociimage.OpenStore(filepath.Join(w, "store"))
		if e != nil {
			return e
		}
		report, err = store.PutVerified(ctx, f, args[3], size)
	} else {
		parent, leases := filepath.Join(w, "sessions"), filepath.Join(w, "leases")
		if e := nativePrivateDir(parent); e != nil {
			return e
		}
		if e := nativePrivateDir(leases); e != nil {
			return e
		}
		if action == "start" || action == "review-partial" || action == "rollback-partial" {
			spec, e := stack.Load(filepath.Join(w, "stack.json"))
			if e != nil {
				return e
			}
			admission := filepath.Join(w, "admission.json")
			pin := args[2]
			if action != "start" {
				pin = args[3]
			}
			a, p, _, e := stack.LoadExercise(spec, admission, pin)
			if e != nil {
				return e
			}
			if e = nativePlanAllowed(a, p); e != nil {
				return e
			}
			if e = nativeAdmissionPaths(ctx, w, a); e != nil {
				return e
			}
			if action == "start" {
				// A real separate pipe observer must retain and acknowledge each
				// original pin. Never derive recovery authority from a later scan.
				stdout, outErr := os.Stdout.Stat()
				info, e := os.Stdin.Stat()
				if e != nil || outErr != nil || stdout.Mode()&os.ModeNamedPipe == 0 || info.Mode()&os.ModeNamedPipe == 0 {
					return errors.New("native start requires independent pipe observer")
				}
				reader := bufio.NewReaderSize(os.Stdin, 128)
				encoder := json.NewEncoder(out)
				report, err = stack.StartLocalWithEvidence(ctx, spec, admission, pin, filepath.Join(w, "store"), parent, binary, leases,
					func(ev stack.LaunchEvidence) error {
						if e := encoder.Encode(struct {
							Type string `json:"type"`
							stack.LaunchEvidence
						}{"evidence", ev}); e != nil {
							return e
						}
						return nativeAck(ctx, reader, ev.Pin)
					})
				return errors.Join(err, encoder.Encode(struct {
					Type   string `json:"type"`
					Report any    `json:"report"`
				}{"result", report}))
			} else {
				dir := filepath.Join(parent, args[2])
				pins := args[5:]
				if action == "rollback-partial" {
					report, err = stack.RollbackPartialLaunch(ctx, spec, admission, pin, dir, binary, args[4], pins[:len(pins)-1])
				} else {
					report, err = stack.ReviewPartialLaunch(ctx, spec, admission, pin, dir, binary, args[4], pins)
				}
			}
		} else {
			dir, pin := filepath.Join(parent, args[2]), args[3]
			switch action {
			case "status":
				report, err = stack.ManageLocal(ctx, dir, pin, binary, false)
			case "observe":
				// Only the explicitly isolated development profile admits
				// this action. Use exactly the native status checks and
				// never encode a failed/partial report or original pin.
				observed, statusErr := stack.ManageLocal(ctx, dir, pin, binary, false)
				projection, projectionErr := projectNativeObservation(observed, pin, statusErr)
				if projectionErr != nil {
					return projectionErr
				}
				return json.NewEncoder(out).Encode(projection)

			case "stop":
				// Explicit observation does not change the stop authority.
				if len(args) == 6 {
					stdin, inErr := os.Stdin.Stat()
					stdout, outErr := os.Stdout.Stat()
					if inErr != nil || outErr != nil || stdin.Mode()&os.ModeNamedPipe == 0 || stdout.Mode()&os.ModeNamedPipe == 0 {
						return errors.New("native stop observation requires separate pipes")
					}
					reader := bufio.NewReaderSize(os.Stdin, 128)
					encoder := json.NewEncoder(out)
					report, err = stack.StopLocalWithEvidence(ctx, dir, pin, binary, func(ev stack.LaunchEvidence) error {
						if e := encoder.Encode(struct {
							Type string `json:"type"`
							stack.LaunchEvidence
						}{"evidence", ev}); e != nil {
							return e
						}
						return nativeAck(ctx, reader, ev.Pin)
					})
					return errors.Join(err, encoder.Encode(struct {
						Type   string `json:"type"`
						Report any    `json:"report"`
					}{"result", report}))
				}
				report, err = stack.ManageLocal(ctx, dir, pin, binary, true)
			case "review-stop":
				report, err = stack.ReviewLocalStop(ctx, dir, pin, binary)
			case "resume-stop":
				report, err = stack.ResumeLocalStop(ctx, dir, pin, binary)
			case "review-prelaunch", "cancel-prelaunch":
				report, err = stack.RecoverPrelaunch(ctx, dir, pin, binary, action == "cancel-prelaunch")
			case "review-start", "finalize-start":
				report, err = stack.FinalizeLocalStart(ctx, dir, pin, binary, action == "finalize-start")
			case "review-cleanup", "release-cleanup":
				report, err = stack.RecoverTerminalCleanup(ctx, dir, pin, binary, action == "release-cleanup")
			default:
				return errCandidateScope
			}
		}
	}
	return errors.Join(err, json.NewEncoder(out).Encode(report))
}

// The CLI is a one-shot process. A bounded goroutine may wait on an inherited
// pipe; on timeout the command returns and the process exits. No subsequent
// mutation is performed without the exact acknowledgement.
func nativeAck(ctx context.Context, reader *bufio.Reader, pin string) error {
	result := make(chan error, 1)
	go func() {
		line, e := reader.ReadSlice('\n')
		if e != nil || string(line) != pin+"\n" {
			result <- errors.New("original evidence acknowledgement refused")
			return
		}
		result <- nil
	}()
	select {
	case e := <-result:
		return errors.Join(e, ctx.Err())
	case <-ctx.Done():
		return errors.New("original evidence acknowledgement deadline exceeded")
	}
}
