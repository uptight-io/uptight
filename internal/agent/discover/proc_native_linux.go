//go:build linux

package discover

// listNative lists processes from the OS on platforms without /proc; Linux
// reads /proc.
func listNative() ([]Process, bool, error) { return nil, false, nil }

// environNative reads a process's environment on platforms without /proc.
func environNative(int) (map[string]string, bool, error) { return nil, false, nil }
