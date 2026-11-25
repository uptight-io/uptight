//go:build windows

package selfupdate

import "golang.org/x/sys/windows/svc"

// Supervised reports whether the agent runs as the Windows service. After
// a swap the service process exits without reporting itself stopped, which
// the service manager treats as a failure and answers with the recovery
// actions `uptight-agent service install` sets (restart after 5 s).
func Supervised() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}
