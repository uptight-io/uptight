//go:build windows

package agent

import "os"

// statOwnerGroup: Windows has no UIDs, so no socket qualifies.
func statOwnerGroup(os.FileInfo) (uid, gid uint32, ok bool) { return 0, 0, false }
