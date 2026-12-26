// Command gccontainers-net joins one container to its private network, and to
// the internet if it may go there. runc runs it inside the engine while it sets
// up a container, and hands it the container's state on standard input. The
// argument is where the engine hears of containers that go out.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/GoreeCloud/containers/internet"
	"github.com/GoreeCloud/containers/network"
)

func main() {
	if err := attach(io.LimitReader(os.Stdin, 1<<20), os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "connect the container: %v\n", err)
		os.Exit(1)
	}
}

func attach(in io.Reader, args []string) error {
	var state struct {
		ID          string            `json:"id"`
		PID         int               `json:"pid"`
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.NewDecoder(in).Decode(&state); err != nil {
		return errors.New("this program is started by the engine only")
	}
	if state.PID < 2 {
		return errors.New("the container has no process")
	}
	if err := network.Seal(state.PID); err != nil {
		return err
	}
	address := state.Annotations[network.Annotation]
	if address != "" {
		a, err := network.Parse(address)
		if err != nil {
			return err
		}
		if err := network.Attach(state.PID, a); err != nil {
			return err
		}
	}
	if state.Annotations[internet.Annotation] != "" {
		if len(args) != 1 {
			return errors.New("the engine did not say where to ask for the internet")
		}
		return internet.Offer(context.Background(), args[0], state.ID, state.PID, address)
	}
	return nil
}
