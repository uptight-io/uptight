//go:build unix

package selfupdate

import (
	"errors"

	"golang.org/x/sys/unix"
)

// DirWritable reports whether the agent may create files in dir, with
// access(2). A read-only mount (systemd's ProtectSystem, a read-only root)
// fails with EROFS, which is explained plainly.
func DirWritable(dir string) error {
	err := unix.Access(dir, unix.W_OK)
	if errors.Is(err, unix.EROFS) {
		return errors.New("read-only file system (under systemd, allow it with ReadWritePaths=" + dir + ")")
	}
	return err
}
