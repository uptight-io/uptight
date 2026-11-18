//go:build !linux

package agent

import "errors"

// KernelRelease is unsupported off Linux.
func KernelRelease() (string, error) {
	return "", errors.ErrUnsupported
}
