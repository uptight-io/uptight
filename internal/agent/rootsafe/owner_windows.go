//go:build windows

package rootsafe

import "os"

func statOwner(os.FileInfo) (uint32, bool) { return 0, false }
