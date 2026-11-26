//go:build !linux && !darwin && !freebsd && !windows

package selfupdate

// Supervised is false where no service manager setup is shipped.
func Supervised() bool { return false }
