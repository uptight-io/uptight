//go:build linux

package agent

import "syscall"

// Statfs calls statfs(2) on path.
func Statfs(path string) (FSStats, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FSStats{}, err
	}
	bs := uint64(st.Frsize)
	if bs == 0 {
		bs = uint64(st.Bsize)
	}
	return FSStats{
		// f_type is a 32-bit magic; on 32-bit platforms the field is signed,
		// so btrfs's 0x9123683E would otherwise come out negative.
		Type:      int64(uint32(st.Type)),
		BlockSize: bs,
		Blocks:    uint64(st.Blocks),
		Bfree:     uint64(st.Bfree),
		Bavail:    uint64(st.Bavail),
		Files:     uint64(st.Files),
		Ffree:     uint64(st.Ffree),
	}, nil
}
