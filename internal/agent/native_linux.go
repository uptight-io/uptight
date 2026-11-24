//go:build linux

package agent

// systemdPlatform: systemd units are discovered and checked on Linux only.
const systemdPlatform = true

// nativeMachineID is the machine's own id on platforms without
// /etc/machine-id; Linux reads that file.
func nativeMachineID() (string, bool) { return "", false }

// nativeOSFacts are the os facts on platforms without os-release.
func nativeOSFacts() map[string]string { return nil }
