// Command fixture is the only process inside the qualification image. It
// reports the confinement it actually observes, then waits for SIGTERM.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// add appends to a file and says what it now holds.
func add(dir string) string {
	f, err := os.OpenFile(dir+"/starts", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return "denied"
	}
	f.WriteString("x")
	f.Close()
	os.Mkdir(dir+"/private", 0o700)
	os.WriteFile(dir+"/private/file", []byte("only mine"), 0o400)
	os.Symlink("/etc/passwd", dir+"/link")
	os.Mkdir(dir+"/closed", 0)
	b, _ := os.ReadFile(dir + "/starts")
	return string(b)
}

// serve answers one line for each connection. "dial" tries to reach another
// place from here, which shows what this container can and cannot reach.
func serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			in := bufio.NewReader(c)
			line, _ := in.ReadString('\n')
			word, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch word {
			case "who":
				name, _ := os.Hostname()
				io.WriteString(c, name+"\n")
			case "echo":
				b, _ := io.ReadAll(in)
				c.Write(b)
			case "find":
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()
				answer := "unknown\n"
				if found, err := net.DefaultResolver.LookupHost(ctx, rest); err == nil {
					answer = strings.Join(found, " ") + "\n"
				} else if ctx.Err() != nil {
					answer = "no answer\n"
				}
				io.WriteString(c, answer)
			case "dial":
				answer := "reached\n"
				if d, err := net.DialTimeout("tcp", rest, 2*time.Second); err != nil {
					answer = "refused: " + err.Error() + "\n"
				} else {
					d.Close()
				}
				io.WriteString(c, answer)
			}
		}()
	}
}

// packets answers over UDP: "who" with the name of this container, "from" with
// the place that the packet came from, and everything else with itself.
func packets(c net.PacketConn) {
	c.(*net.UDPConn).SetReadBuffer(4 << 20) // the test sends many at once
	b := make([]byte, 64<<10)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		switch string(b[:n]) {
		case "who":
			name, _ := os.Hostname()
			c.WriteTo([]byte(name), from)
		case "from":
			c.WriteTo([]byte(from.String()), from)
		default:
			c.WriteTo(b[:n], from)
		}
	}
}

func main() {
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "exit7":
		os.Exit(7)
	case "finish": // a job that ends well
		os.Stdout.WriteString("did it\n")
		os.Exit(0)
	case "eat": // more memory than any test allows
		var held [][]byte
		for {
			b := make([]byte, 8<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			held = append(held, b)
			if len(held) > 512 {
				os.Exit(9) // the limit did not work
			}
		}
	}
	report := map[string]string{}
	if mode == "chatter" { // far more output than may be kept
		line := strings.Repeat("x", 1023) + "\n"
		for range 40 << 10 {
			os.Stdout.WriteString(line)
		}
		os.Stderr.WriteString("said everything\n")
	}
	if mode == "keep" { // count the starts in a volume, and leave awkward files
		report["add"] = add(os.Args[2])
	}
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
	probe("write_root", os.WriteFile("/written", nil, 0o600))
	probe("write_hosts", os.WriteFile("/etc/hosts", []byte("x"), 0o600))
	probe("write_tmp", os.WriteFile("/tmp/written", nil, 0o600))
	nets, _ := os.ReadFile("/proc/net/dev")
	var links []string
	for _, line := range strings.Split(string(nets), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok {
			links = append(links, strings.TrimSpace(name))
		}
	}
	report["links"] = strings.Join(links, ",")
	group, _ := os.ReadFile("/proc/self/cgroup")
	report["cgroup"] = strings.TrimSpace(string(group))
	ents, _ := os.ReadDir("/")
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	report["root"] = strings.Join(names, ",")
	if mode == "serve" {
		l, err := net.Listen("tcp4", ":8080")
		if err != nil {
			os.Exit(8)
		}
		u, err := net.ListenPacket("udp4", ":8080")
		if err != nil {
			os.Exit(8)
		}
		go serve(l)
		go packets(u)
	}
	stop := make(chan os.Signal, 1)
	if mode == "stubborn" {
		signal.Ignore(syscall.SIGTERM)
	} else {
		signal.Notify(stop, syscall.SIGTERM)
	}
	json.NewEncoder(os.Stdout).Encode(report)
	if mode == "stubborn" {
		time.Sleep(time.Hour) // waiting on a channel nobody writes to would crash
	}
	<-stop
	os.Stdout.WriteString("bye\n")
}
