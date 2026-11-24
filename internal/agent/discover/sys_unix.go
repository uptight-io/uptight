//go:build !windows

package discover

import (
	"os/exec"
	"syscall"
)

// safeOpenFlags are added when opening a file a local user may control:
// never follow a symlink, never block on a FIFO.
const safeOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// setCredential runs c as uid:gid (Linux only: elsewhere the agent does
// not drop privileges for its helpers).
func setCredential(c *exec.Cmd, uid, gid int, linux bool) {
	if linux {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	}
}
