// Command gcc-observe prints one read-only inventory snapshot from a local
// containerd socket. Engineering-only; not the gccontainers CLI.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	inventory "github.com/GoreeCloud/containers/adapters/containerd/inventory"
	"github.com/GoreeCloud/containers/adapters/containerd/transport"
	containers "github.com/containerd/containerd/api/services/containers/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	version "github.com/containerd/containerd/api/services/version/v1"
)

func main() {
	socket := flag.String("socket", "", "absolute path of a private containerd socket (required)")
	namespace := flag.String("namespace", "", "containerd namespace to read (required)")
	flag.Parse()
	if *socket == "" || *namespace == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*socket, *namespace); err != nil {
		fmt.Fprintln(os.Stderr, "gcc-observe:", err)
		os.Exit(1)
	}
}

func run(socket, namespace string) error {
	conn, err := transport.Dial(socket, uint32(os.Geteuid()))
	if err != nil {
		return err
	}
	defer conn.Close()
	snap, err := inventory.Adapter{
		Version:    version.NewVersionClient(conn),
		Containers: containers.NewContainersClient(conn),
		Images:     images.NewImagesClient(conn),
	}.Observe(context.Background(), namespace)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(snap)
}
