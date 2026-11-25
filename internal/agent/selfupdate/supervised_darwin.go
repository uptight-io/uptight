//go:build darwin

package selfupdate

import "os"

// Supervised reports whether launchd runs the agent: a launchd daemon's
// parent is launchd (pid 1), and the plist's KeepAlive (SuccessfulExit
// false) starts it again after any non-zero exit, ExitRestart included.
func Supervised() bool { return os.Getppid() == 1 }
