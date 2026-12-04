package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/engine"
	"github.com/GoreeCloud/containers/internal/localapi"
	"github.com/GoreeCloud/containers/internal/stack"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
)

func tlsPreview(args []string, out io.Writer) error {
	if len(args) != 8 || args[7] != "--experimental" {
		return errors.New("usage: serve-tls-preview SOCKET CERT KEY CLIENT_CA CLIENT_SHA SCOPES PORT --experimental")
	}
	p, e := strconv.Atoi(args[6])
	if e != nil {
		return errors.New("invalid loopback port")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return localapi.ServeTLSPreview(ctx, args[0], args[1], args[2], args[3], args[4], args[5], p, func(host string) error {
		return json.NewEncoder(out).Encode(map[string]any{"listen": host, "readOnly": true, "identityIntegrationVerified": false, "deploymentAuthorized": false})
	})
}

func catalogTLS(args []string, out io.Writer) error {
	if len(args) != 8 || args[7] != "--experimental" {
		return errors.New("usage: serve-catalog-tls-preview CERT KEY CLIENT_CA CLIENT_SHA PRIVATE_GRANT GRANT_SHA PORT --experimental")
	}
	p, e := strconv.Atoi(args[6])
	if e != nil {
		return e
	}
	bin, e := exec.LookPath("runc")
	if e != nil {
		return e
	}
	bin, e = filepath.Abs(bin)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e = engine.TrustedRuntimeBinary(bin); e != nil {
		return e
	}
	if e = engine.VerifyManagedStaging(ctx); e != nil {
		return e
	}
	return localapi.ServeCatalogTLSPreview(ctx, args[0], args[1], args[2], args[3], args[5], p, func(host string) error {
		return json.NewEncoder(out).Encode(map[string]any{"listen": host, "stagingOnly": true, "deploymentAuthorized": false})
	}, func(c context.Context) (json.RawMessage, error) {
		r, e := stack.ExecuteCatalogGrant(c, args[4], args[5], args[3], bin)
		if e != nil {
			return nil, e
		}
		return json.Marshal(r)
	})
}
