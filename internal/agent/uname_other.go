//go:build !linux

package agent

import "github.com/shirou/gopsutil/v4/host"

// KernelRelease is the kernel version the OS reports: Darwin's on macOS,
// the build number on Windows, FreeBSD's release.
func KernelRelease() (string, error) {
	return host.KernelVersion()
}
