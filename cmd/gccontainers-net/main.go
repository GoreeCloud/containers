// Command gccontainers-net joins one container to its private network. runc
// runs it inside the engine while it sets up a container, and hands it the
// container's state on standard input.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/GoreeCloud/containers/network"
)

func main() {
	if err := attach(io.LimitReader(os.Stdin, 1<<20)); err != nil {
		fmt.Fprintf(os.Stderr, "join the private network: %v\n", err)
		os.Exit(1)
	}
}

func attach(in io.Reader) error {
	var state struct {
		PID         int               `json:"pid"`
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.NewDecoder(in).Decode(&state); err != nil {
		return errors.New("this program is started by the engine only")
	}
	a, err := network.Parse(state.Annotations[network.Annotation])
	if err != nil {
		return err
	}
	if state.PID < 2 {
		return errors.New("the container has no process")
	}
	return network.Attach(state.PID, a)
}
