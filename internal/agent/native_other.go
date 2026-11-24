//go:build !linux

package agent

import (
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v4/host"
)

// systemdPlatform: there is no systemd off Linux.
const systemdPlatform = false

// nativeMachineID is the OS's machine id where there is no
// /etc/machine-id: the IOPlatformUUID on macOS, the MachineGuid on
// Windows, kern.hostuuid on FreeBSD (gopsutil host.HostID).
func nativeMachineID() (string, bool) {
	id, err := host.HostID()
	if err != nil {
		return "", false
	}
	id = strings.TrimSpace(id)
	return id, id != ""
}

// osIDs are the os fact of each platform, like os-release's ID.
var osIDs = map[string]string{"darwin": "macos", "windows": "windows", "freebsd": "freebsd", "openbsd": "openbsd", "netbsd": "netbsd"}

// nativeOSFacts are os, os_version and os_name from the OS where there is
// no os-release, and virt when the OS reports running as a guest.
func nativeOSFacts() map[string]string {
	out := map[string]string{"os": osIDs[runtime.GOOS]}
	if out["os"] == "" {
		out["os"] = runtime.GOOS
	}
	info, err := host.Info()
	if err != nil {
		return out
	}
	out["os_version"] = info.PlatformVersion
	name := info.Platform
	switch runtime.GOOS {
	case "darwin":
		name = "macOS"
	case "freebsd":
		name = "FreeBSD"
	}
	if name != "" {
		out["os_name"] = strings.TrimSpace(name + " " + info.PlatformVersion)
	}
	if runtime.GOOS == "windows" && info.Platform != "" {
		out["os_name"] = info.Platform // "Microsoft Windows Server 2022 Datacenter"
	}
	if info.VirtualizationRole == "guest" && info.VirtualizationSystem != "" {
		out["virt"] = info.VirtualizationSystem
	}
	return out
}
