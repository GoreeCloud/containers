//go:build !linux || !amd64

package volume

import (
	"errors"
	"os"
)

func renameNoReplace(_ *os.File, _, _ string) error {
	return errors.New("atomic no-replace volume publication is not qualified for this architecture")
}
