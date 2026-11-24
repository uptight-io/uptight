//go:build !linux

package agent

import (
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v4/disk"

	"github.com/brandonmc21/uptight/internal/agent/discover"
)

// nativeMounts lists the mounted filesystems from the OS (gopsutil) on
// macOS, Windows and the BSDs, shaped like mountinfo entries so the same
// disk selection applies: each entry is its own parent (none covers
// another), its device is its Dev, and its type is lower case. Windows
// drives are C:\ style; macOS's sealed system volumes other than / and
// the Data volume are left out.
func nativeMounts() ([]discover.Mount, bool, error) {
	ps, err := disk.Partitions(false)
	if err != nil {
		return nil, true, err
	}
	out := make([]discover.Mount, 0, len(ps))
	for i, p := range ps {
		mp := p.Mountpoint
		if runtime.GOOS == "windows" && len(mp) == 2 && mp[1] == ':' {
			mp += `\`
		}
		if !nativeMountWanted(runtime.GOOS, mp) {
			continue
		}
		ro := false
		for _, o := range p.Opts {
			if o == "ro" || o == "rdonly" || o == "read-only" {
				ro = true
			}
		}
		dev := p.Device
		if dev == "" {
			dev = mp
		}
		out = append(out, discover.Mount{ID: i + 1, ParentID: i + 1, Dev: dev, Root: "/", MountPoint: mp,
			FSType: strings.ToLower(p.Fstype), Source: p.Device, SuperRO: ro && mp != "/"})
	}
	return out, true, nil
}

// nativeMountWanted leaves out macOS's system volumes but the Data volume:
// / is the sealed, read-only system snapshot, whose used % leaves out every
// user and application file; /System/Volumes/Data holds them and shares
// the disk's free space; VM, Preboot, Update, xarts, Hardware and
// iSCPreboot are housekeeping.
func nativeMountWanted(goos, mp string) bool {
	if goos != "darwin" {
		return true
	}
	if mp == "/" {
		return false
	}
	if strings.HasPrefix(mp, "/System/Volumes/") {
		return mp == "/System/Volumes/Data"
	}
	return true
}
