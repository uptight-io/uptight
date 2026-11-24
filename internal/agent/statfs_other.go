//go:build !linux

package agent

import "github.com/shirou/gopsutil/v4/disk"

// statfsBlock is the block size native usage is expressed in.
const statfsBlock = 1024

// Statfs measures the filesystem at path from the OS (gopsutil) on macOS,
// Windows and the BSDs, in 1 KiB blocks. Type is 0: the wrong-filesystem
// guard needs Linux's f_type.
func Statfs(path string) (FSStats, error) {
	u, err := disk.Usage(path)
	if err != nil {
		return FSStats{}, err
	}
	free := u.Total - min(u.Used, u.Total) // includes space reserved for root
	return FSStats{
		BlockSize: statfsBlock,
		Blocks:    u.Total / statfsBlock,
		Bfree:     free / statfsBlock,
		Bavail:    u.Free / statfsBlock,
		Files:     u.InodesTotal,
		Ffree:     u.InodesFree,
	}, nil
}
