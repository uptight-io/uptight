// Package rootsafe checks that files the root agent trusts are root-owned and
// not group- or world-writable.
package rootsafe

import "os"

// StatOwner returns the owner UID of fi, or ok=false when it is unknown
// (always on Windows, which has no UIDs: nothing there counts as safe, so
// the root-only paths that need it stay off). Tests replace it.
var StatOwner = statOwner

// Unsafe returns the first path that cannot be stat'ed, is not root-owned or
// is group or world writable, or "" when every path is safe. Symlinks are
// followed.
func Unsafe(paths ...string) string {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return p
		}
		uid, ok := StatOwner(fi)
		if !ok || uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return p
		}
	}
	return ""
}
