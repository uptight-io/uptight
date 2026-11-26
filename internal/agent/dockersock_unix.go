//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// statOwnerGroup returns the owner UID and GID of fi.
func statOwnerGroup(fi os.FileInfo) (uid, gid uint32, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return st.Uid, st.Gid, true
}
