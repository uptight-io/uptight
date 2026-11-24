//go:build windows

package discover

import "os/exec"

// safeOpenFlags: Windows has no O_NOFOLLOW or FIFOs to guard against; the
// regular-file check after opening still applies.
const safeOpenFlags = 0

// setCredential does nothing on Windows: helpers run as the service user.
func setCredential(*exec.Cmd, int, int, bool) {}
