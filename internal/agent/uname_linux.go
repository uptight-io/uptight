//go:build linux

package agent

import "syscall"

// KernelRelease is the kernel release, as uname -r prints it, read with the
// uname(2) system call.
func KernelRelease() (string, error) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "", err
	}
	// Release is [65]int8 on amd64 and [65]uint8 on arm64.
	b := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b), nil
}
