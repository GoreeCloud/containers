package engine

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

// AutoUnit starts the engine when the person logs in, or with the computer if
// they may linger. The engine's own unit stays the one that Start creates, so
// there is only one place that says how it runs.
const AutoUnit = "gccontainers-autostart.service"

const autoMark = "# Written by gccontainers. To remove it: gccontainers engine autostart off\n"

func autoFile() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("%s is not a full path", dir)
	}
	return filepath.Join(dir, "systemd", "user", AutoUnit), nil
}

// ours reports whether the unit file is there, and refuses one that somebody
// else wrote.
func ours(file string) (bool, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if !strings.HasPrefix(string(b), autoMark) {
		return false, fmt.Errorf("%s was not written by gccontainers, so it is left alone", file)
	}
	return true, nil
}

// Autostart reports whether the engine starts by itself.
func Autostart() bool {
	return exec.Command("systemctl", "--user", "is-enabled", "--quiet", AutoUnit).Run() == nil
}

// SetAutostart turns that on or off. It neither starts nor stops the engine.
func SetAutostart(p Paths, on bool) (bool, error) {
	file, err := autoFile()
	if err != nil {
		return false, err
	}
	there, err := ours(file)
	if err != nil {
		return false, err
	}
	if !on {
		if !there {
			return false, nil
		}
		if err := userctl("disable", "--quiet", AutoUnit); err != nil {
			return false, err
		}
		if err := os.Remove(file); err != nil {
			return false, err
		}
		return true, userctl("daemon-reload")
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return false, err
	}
	// It will run unattended, so nobody else may be able to replace it.
	if err := checkOwned(exe, 0, 0o022, true); err != nil {
		return false, err
	}
	if err := p.checkBinaries(); err != nil {
		return false, err
	}
	text, err := autoText(exe, p.Bin, os.Getenv("XDG_DATA_HOME"))
	if err != nil {
		return false, err
	}
	if there && Autostart() {
		if b, err := os.ReadFile(file); err == nil && string(b) == text {
			return false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return false, err
	}
	if err := os.WriteFile(file+".new", []byte(text), 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(file+".new", file); err != nil {
		return false, err
	}
	if err := userctl("daemon-reload"); err != nil {
		return false, err
	}
	return true, userctl("enable", "--quiet", AutoUnit)
}

func userctl(args ...string) error {
	if out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func autoText(exe, bin, data string) (string, error) {
	var bad error
	// systemd reads backslashes, quotes and percent signs its own way. The
	// colon below keeps it from filling in variables.
	quote := func(s string) string {
		if strings.ContainsFunc(s, unicode.IsControl) {
			bad = fmt.Errorf("%q cannot be used in a start file", s)
		}
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(s) + `"`
	}
	env := ""
	if data != "" {
		env = "Environment=" + quote("XDG_DATA_HOME="+data) + "\n"
	}
	return autoMark + `[Unit]
Description=Start GoreeCloud Containers
StartLimitIntervalSec=600
StartLimitBurst=5

[Service]
Type=oneshot
ExecStart=:` + quote(exe) + ` engine start --engine-dir ` + quote(bin) + `
` + env + `Restart=on-failure
RestartSec=15

[Install]
WantedBy=default.target
`, bad
}
