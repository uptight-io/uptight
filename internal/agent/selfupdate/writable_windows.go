//go:build windows

package selfupdate

// DirWritable is not checked ahead on Windows: the service runs as
// LocalSystem, which may write its install folder. A failure shows up as
// the outcome of the update instead.
func DirWritable(string) error { return nil }
