//go:build linux

package hostres

// readNative reads s from the OS's own APIs on platforms without /proc. On
// Linux the /proc and cgroup readers are used, so it reads nothing.
func readNative(*Sample) bool { return false }

// NativeMode reports whether host measurements come from readNative.
const NativeMode = false
