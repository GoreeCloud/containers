// Package health provides bounded application response verification over
// an already-authorized connected stream. It does not dial or join networks.
package health

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const MaxResponse = 4096

var pathPattern = regexp.MustCompile("^/[a-zA-Z0-9/_-]{0,127}$")
var digestPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

type HTTPExpectation struct {
	Path       string
	BodySHA256 string
	Timeout    time.Duration
}
type Observation struct {
	ResponseVerified bool `json:"responseVerified"`
	StatusMatched    bool `json:"statusMatched"`
	BodyMatched      bool `json:"bodyMatched"`
}

func (p HTTPExpectation) Validate() error { return p.validate() }

func (p HTTPExpectation) validate() error {
	if !pathPattern.MatchString(p.Path) || strings.Contains(p.Path, "//") || !digestPattern.MatchString(p.BodySHA256) || p.Timeout < 100*time.Millisecond || p.Timeout > 5*time.Second {
		return errors.New("invalid bounded HTTP expectation")
	}
	return nil
}

// Probe consumes a dedicated stream and always closes it. The caller owns
// endpoint authorization. No redirect, proxy, DNS, retry, credential or log.
func Probe(ctx context.Context, conn net.Conn, p HTTPExpectation) (Observation, error) {
	var empty Observation
	if conn == nil {
		return empty, errors.New("connected stream required")
	}
	defer conn.Close()
	if ctx == nil {
		return empty, errors.New("context required")
	}
	if e := p.validate(); e != nil {
		return empty, e
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	deadline := time.Now().Add(p.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if e := conn.SetDeadline(deadline); e != nil {
		return empty, errors.New("probe deadline unavailable")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	req := "GET " + p.Path + " HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n"
	if n, e := io.WriteString(conn, req); e != nil || n != len(req) {
		return empty, errors.New("probe request incomplete")
	}
	raw, e := io.ReadAll(io.LimitReader(conn, MaxResponse+1))
	if e != nil || len(raw) > MaxResponse {
		return empty, errors.New("bounded response unavailable")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	return verify(raw, p)
}
func verify(raw []byte, p HTTPExpectation) (Observation, error) {
	var empty Observation
	if len(raw) > MaxResponse {
		return empty, errors.New("response too large")
	}
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return empty, errors.New("incomplete response framing")
	}
	lines := strings.Split(string(head), "\r\n")
	status := strings.SplitN(lines[0], " ", 3)
	if len(status) != 3 || status[0] != "HTTP/1.1" || len(status[1]) != 3 {
		return empty, errors.New("unsupported response status")
	}
	code, e := strconv.Atoi(status[1])
	if e != nil || code < 200 || code > 599 {
		return empty, errors.New("unsupported response status")
	}
	for _, c := range status[1] {
		if c < '0' || c > '9' {
			return empty, errors.New("unsupported response status")
		}
	}
	headers := map[string]string{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		k = strings.ToLower(k)
		if !ok || (k != "content-length" && k != "connection") {
			return empty, errors.New("unsupported response header")
		}
		if _, ok := headers[k]; ok {
			return empty, errors.New("duplicate response header")
		}
		headers[k] = strings.Trim(v, " \t")
	}
	length := headers["content-length"]
	if len(headers) != 2 || length == "" || headers["connection"] != "close" {
		return empty, errors.New("explicit close and length required")
	}
	for _, c := range length {
		if c < '0' || c > '9' {
			return empty, errors.New("invalid response length")
		}
	}
	n, e := strconv.Atoi(length)
	if e != nil || n != len(body) {
		return empty, errors.New("response length mismatch")
	}
	result := Observation{StatusMatched: code == 200, BodyMatched: fmt.Sprintf("sha256:%x", sha256.Sum256(body)) == p.BodySHA256}
	result.ResponseVerified = result.StatusMatched && result.BodyMatched
	return result, nil
}
