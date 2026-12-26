// Package handover passes open files between programs of the same person,
// together with a short message. The receiver's socket lies in a folder that
// only this person can enter; the check of the sender is a second lock.
package handover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxMessage = 16 << 10
	limit      = 10 * time.Second
)

type answer struct {
	Error string `json:"error,omitempty"`
	Data  []byte `json:"data,omitempty"`
}

// Send hands over v and copies of the files, and returns what the receiver
// answers.
func Send(ctx context.Context, socket string, v any, files ...int) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > maxMessage {
		return nil, errors.New("the request is too long")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unixpacket", socket)
	if err != nil {
		return nil, fmt.Errorf("reach the engine: %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(limit))
	var oob []byte
	if len(files) > 0 {
		oob = unix.UnixRights(files...)
	}
	if _, _, err := c.(*net.UnixConn).WriteMsgUnix(b, oob, nil); err != nil {
		return nil, err
	}
	in := make([]byte, 2*maxMessage)
	n, err := c.Read(in)
	if err != nil {
		return nil, err
	}
	var a answer
	if err := json.Unmarshal(in[:n], &a); err != nil {
		return nil, err
	}
	if a.Error != "" {
		return nil, errors.New(a.Error)
	}
	return a.Data, nil
}

// Handler deals with one request. The files are its own if it returns no
// error; otherwise they are closed for it.
type Handler func(message []byte, files []*os.File) ([]byte, error)

// Serve deals with requests until ctx ends.
func Serve(ctx context.Context, socket string, maxFiles int, handle Handler) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	for {
		c, err := l.AcceptUnix()
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(limit))
			var a answer
			data, err := receive(c, maxFiles, handle)
			if a.Data = data; err != nil {
				a = answer{Error: err.Error()}
			}
			if b, err := json.Marshal(a); err == nil {
				c.Write(b)
			}
		}()
	}
}

func receive(c *net.UnixConn, maxFiles int, handle Handler) (out []byte, err error) {
	b := make([]byte, maxMessage)
	oob := make([]byte, unix.CmsgSpace(4*max(maxFiles, 1)))
	n, oobn, flags, _, err := c.ReadMsgUnix(b, oob)
	if err != nil {
		return nil, err
	}
	var files []*os.File
	defer func() {
		if err != nil {
			CloseAll(files)
		}
	}()
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return nil, err
		}
		for _, fd := range fds {
			unix.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "handed over"))
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(files) > maxFiles {
		return nil, errors.New("the request is too long")
	}
	if err := ownPeer(c); err != nil {
		return nil, err
	}
	return handle(b[:n], files)
}

// CloseAll closes every file.
func CloseAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// ownPeer accepts only the person who runs the engine.
func ownPeer(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		return errors.Join(err, credErr)
	}
	if int(cred.Uid) != os.Getuid() {
		return errors.New("it came from another user")
	}
	return nil
}

// Ended returns when a process has, or ctx. A pidfd becomes readable then, and
// unlike a number it can never come to mean another process.
func Ended(ctx context.Context, process *os.File) {
	fds := []unix.PollFd{{Fd: int32(process.Fd()), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if n, err := unix.Poll(fds, 1000); n > 0 || err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
	}
}
