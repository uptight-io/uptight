//go:build darwin

package selfupdate

import (
	"os"
	"syscall"
)

// Supervised reports whether launchd runs the agent as a job (launchdJob):
// the plist's KeepAlive (SuccessfulExit false) starts it again after any
// non-zero exit, ExitRestart included.
func Supervised() bool {
	return launchdJob(os.Getppid(), syscall.Getpgrp(), os.Getpid(), os.Getenv("XPC_SERVICE_NAME"))
}
