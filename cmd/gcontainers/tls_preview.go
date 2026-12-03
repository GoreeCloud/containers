package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/containers/internal/localapi"
	"io"
	"os"
	"os/signal"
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
