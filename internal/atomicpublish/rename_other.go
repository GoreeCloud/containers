//go:build !linux || !amd64

package atomicpublish

import (
	"errors"
	"os"
)

func RenameNoReplace(_ *os.File, _, _ string) error {
	return errors.New("atomic no-replace publication is not qualified for this architecture")
}
