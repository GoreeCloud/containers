package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

const relayDirectionLimit int64 = 1 << 20

type RelayStreamResult struct {
	ToTarget int64
	ToClient int64
}
type halfCloseConn interface {
	net.Conn
	CloseWrite() error
}

// bridgeRelayStreams forwards opaque bytes only between two already
// connected, admitted endpoints. It cannot choose a destination or listen.
// Both directions are bounded independently. An over-limit byte is never
// forwarded. EOF is propagated as a half-close for request/response protocols.
func bridgeRelayStreams(ctx context.Context, client, target halfCloseConn, limit int64, deadline time.Time) (RelayStreamResult, error) {
	var r RelayStreamResult
	if ctx == nil || client == nil || target == nil || limit < 1 || limit > relayDirectionLimit || deadline.IsZero() || time.Until(deadline) <= 0 || time.Until(deadline) > 15*time.Second {
		return r, errors.New("invalid relay stream bounds")
	}
	defer client.Close()
	defer target.Close()
	if e := ctx.Err(); e != nil {
		return r, e
	}
	if e := client.SetDeadline(deadline); e != nil {
		return r, e
	}
	if e := target.SetDeadline(deadline); e != nil {
		return r, e
	}
	type result struct {
		index int
		n     int64
		e     error
	}
	done := make(chan result, 2)
	copyBounded := func(index int, dst, src halfCloseConn) {
		n, e := io.CopyN(dst, src, limit)
		if e == nil {
			// The next byte must be EOF, not a silently truncated successful stream.
			var b [1]byte
			read, err := src.Read(b[:])
			if read != 0 || err != io.EOF {
				e = errors.New("relay direction byte limit reached")
			}
		} else if e == io.EOF {
			e = nil
		}
		if e == nil {
			e = dst.CloseWrite()
		}
		done <- result{index, n, e}
	}
	go copyBounded(0, target, client)
	go copyBounded(1, client, target)
	stop := ctx.Done()
	var failure error
	for completed := 0; completed < 2; {
		select {
		case v := <-done:
			completed++
			if v.index == 0 {
				r.ToTarget = v.n
			} else {
				r.ToClient = v.n
			}
			if v.e != nil && failure == nil {
				failure = v.e
				client.Close()
				target.Close()
			}
		case <-stop:
			if failure == nil {
				failure = ctx.Err()
			}
			client.Close()
			target.Close()
			stop = nil
		}
	}
	if failure != nil {
		return r, failure
	}
	return r, ctx.Err()
}
