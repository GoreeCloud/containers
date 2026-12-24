// Command gccontainers-log writes what one container prints to a file of
// limited size. The engine starts one for each container. It is a program of
// its own so that it stays small, and it keeps working if the engine crashes.
//
//	gccontainers-log file PATH
//
// The engine passes the program's output on 3 and its errors on 4, and waits
// for one byte on 5 before it starts the container.
package main

import (
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/GoreeCloud/containers/logfile"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] != "file" {
		os.Stderr.WriteString("gccontainers-log is started by the engine only\n")
		os.Exit(2)
	}
	// The engine asks it to end once the container has. It ends by itself
	// when everything has been read, so that nothing is cut off.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	w := &logfile.Writer{Path: os.Args[2], Limit: logfile.Limit}
	w.Write(nil) // the file exists from the start, even for a silent program
	ready := os.NewFile(5, "ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		os.Exit(1)
	}
	ready.Close()
	var both sync.WaitGroup
	for fd := range uintptr(2) {
		both.Go(func() { io.Copy(onlyWriter{w}, os.NewFile(3+fd, "output")) })
	}
	both.Wait()
}

// onlyWriter keeps io.Copy from looking for a shortcut around the limit.
type onlyWriter struct{ io.Writer }
