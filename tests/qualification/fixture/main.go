// Command fixture is the only process inside the qualification image. It
// reports the confinement it actually observes, then waits for SIGTERM.
package main

import (
	"encoding/json"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "exit7" {
		os.Exit(7)
	}
	report := map[string]string{}
	// Positive control: if the root itself is unreadable, every later probe
	// fails for the wrong reason and must not count as confinement.
	report["control"] = "ok"
	status, err := os.ReadFile("/proc/self/status")
	if _, dirErr := os.ReadDir("/"); err != nil || dirErr != nil {
		report["control"] = "unreadable root"
	}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		switch k {
		case "Uid", "CapEff", "CapBnd", "NoNewPrivs", "Seccomp":
			if ok {
				report[k] = strings.TrimSpace(v)
			}
		}
	}
	report["pid"] = "other"
	if os.Getpid() == 1 {
		report["pid"] = "1"
	}
	report["hostname"], _ = os.Hostname()
	probe := func(name string, err error) {
		report[name] = "ALLOWED"
		if err != nil {
			report[name] = "denied"
		}
	}
	probe("write_sysrq", os.WriteFile("/proc/sysrq-trigger", []byte("h"), 0))
	probe("write_proc_sys", os.WriteFile("/proc/sys/kernel/domainname", []byte("x"), 0))
	probe("mount_tmpfs", syscall.Mount("tmpfs", "/tmp", "tmpfs", 0, ""))
	probe("unshare_user", syscall.Unshare(syscall.CLONE_NEWUSER))
	kcore, err := os.Open("/proc/kcore")
	if err == nil {
		b := make([]byte, 1)
		if n, _ := kcore.Read(b); n == 0 {
			err = os.ErrPermission
		}
	}
	probe("read_kcore", err)
	ents, _ := os.ReadDir("/")
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	report["root"] = strings.Join(names, ",")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	json.NewEncoder(os.Stdout).Encode(report)
	<-stop
}
