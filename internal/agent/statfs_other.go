//go:build !linux

package agent

// Statfs is linux only; elsewhere it returns ErrStatfsUnsupported.
func Statfs(string) (FSStats, error) {
	return FSStats{}, ErrStatfsUnsupported
}
