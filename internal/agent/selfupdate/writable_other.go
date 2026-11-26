//go:build !unix && !windows

package selfupdate

import "errors"

// DirWritable fails: self-update is not supported on this platform.
func DirWritable(string) error { return errors.New("not supported on this platform") }
