package discover

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Mount is one /proc/self/mountinfo line. Paths are unescaped.
type Mount struct {
	ID, ParentID int    // fields 0 and 1
	Dev          string // "major:minor"
	Root         string // the mount's root within its filesystem
	MountPoint   string
	FSType       string
	Source       string // e.g. /dev/nvme0n1p1
	SuperRO      bool   // the first super option is "ro"
}

// DiskFSTypes are the local filesystem types watched as disks. Every other
// type (tmpfs, overlay, squashfs, proc, network and FUSE filesystems, ...)
// is skipped.
var DiskFSTypes = []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "vfat",
	// macOS, Windows and FreeBSD (from the native mount list; lower case).
	"apfs", "hfs", "ntfs", "refs", "exfat", "fat32", "ufs"}

// ExcludedMountPrefixes are pseudo and runtime trees whose mounts are never
// disks, matched with strings.HasPrefix.
var ExcludedMountPrefixes = []string{"/run/", "/snap/", "/proc/", "/sys/", "/dev/"}

// ExcludedMountSegments are container-runtime, Kubernetes, LXD and snapshot
// directories, matched anywhere in the mount point with strings.Contains so
// relocated roots (/data/docker/..., /host/var/lib/kubelet/...) are covered.
// Every entry ends in "/" or ".", so a mount exactly at a runtime root
// (/var/lib/docker, /data/docker, /host) is kept.
var ExcludedMountSegments = []string{
	"/var/lib/kubelet/", "/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxd/", "/var/lib/incus/", "/var/lib/lxc/", "/var/lib/k0s/", "/var/lib/rancher/",
	"/var/snap/lxd/", "/var/snap/microk8s/",
	"/kubelet/pods/", "/kubelet/plugins/", "/plugins/kubernetes.io/", "/volumes/kubernetes.io~",
	"/docker/overlay2/", "/docker/zfs/graph/", "/docker/btrfs/subvolumes/", "/docker/devicemapper/mnt/",
	"/containers/storage/", "/io.containerd.", "/.zfs/snapshot/",
}

// MaxMountPointLen is the longest mount point SelectDisks accepts.
const MaxMountPointLen = 1024

// ParseMountInfo parses /proc/self/mountinfo. Malformed lines are skipped;
// the error is only a read error.
func ParseMountInfo(r io.Reader) ([]Mount, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var out []Mount
	for sc.Scan() {
		if m, ok := parseMountLine(sc.Text()); ok {
			out = append(out, m)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	return out, nil
}

// parseMountLine parses one mountinfo line:
//
//	ID parentID major:minor root mountpoint options [optional...] - fstype source superoptions
func parseMountLine(line string) (Mount, bool) {
	f := strings.Fields(line)
	if len(f) < 10 {
		return Mount{}, false
	}
	sep := -1
	for i := 6; i < len(f); i++ {
		if f[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+3 >= len(f) {
		return Mount{}, false
	}
	id, err := strconv.Atoi(f[0])
	if err != nil || !isDecimal(f[0]) {
		return Mount{}, false
	}
	parent, err := strconv.Atoi(f[1])
	if err != nil || !isDecimal(f[1]) {
		return Mount{}, false
	}
	major, minor, ok := strings.Cut(f[2], ":")
	if !ok || !isDecimal(major) || !isDecimal(minor) {
		return Mount{}, false
	}
	super, _, _ := strings.Cut(f[sep+3], ",")
	return Mount{
		ID:         id,
		ParentID:   parent,
		Dev:        f[2],
		Root:       unescapeOctal(f[3]),
		MountPoint: unescapeOctal(f[4]),
		FSType:     f[sep+1],
		Source:     unescapeOctal(f[sep+2]),
		SuperRO:    super == "ro",
	}, true
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// unescapeOctal decodes the kernel's \NNN escapes (\040 space, \011 tab,
// \012 newline, \134 backslash). Anything else is kept as is.
func unescapeOctal(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '3' && isOctal(s[i+2]) && isOctal(s[i+3]) {
			v := (s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0')
			b.WriteByte(v)
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// isOctal reports whether c is an octal digit. The first digit of a \NNN
// escape must be 0-3 so the value fits a byte; unescapeOctal checks that.
func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// ReadMountInfo opens path (normally /proc/self/mountinfo) and parses it.
func ReadMountInfo(path string) ([]Mount, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open mountinfo: %w", err)
	}
	defer f.Close()
	return ParseMountInfo(f)
}

// MountStack is what is mounted at one mount point.
type MountStack struct {
	Top       Mount // what path lookups (and statfs) see
	Automount bool  // some entry in the stack is autofs
	// Visible is false when every entry at the mount point is hidden,
	// for example because a later mount covers a parent directory. Path
	// lookups then resolve through the covering mount, not Top.
	Visible bool
}

// Stacks groups mounts by MountPoint. An entry is hidden when another
// entry at the same MountPoint has it as ParentID (it is covered), or
// when the mount it sits on is not visible (transitively; a ParentID not
// in the table counts as visible). When the parent is at the same
// MountPoint, the entry sits on the spot the parent covers, so the
// parent's own reachability counts, not the fact that this entry covers
// it. An entry is also hidden when a later line with the same ParentID
// is mounted at an ancestor of its MountPoint (mounted over a parent
// directory). Top is the last visible line at the MountPoint, or the last
// line when none is visible (Visible is then false). Automount is true when any entry at the
// MountPoint, hidden or not, has FSType "autofs".
func Stacks(mounts []Mount) map[string]MountStack {
	byID := make(map[int]int, len(mounts)) // ID -> index
	for i, m := range mounts {
		byID[m.ID] = i
	}
	covered := make([]bool, len(mounts))
	for _, m := range mounts {
		if pi, ok := byID[m.ParentID]; ok && m.ParentID != m.ID && mounts[pi].MountPoint == m.MountPoint {
			covered[pi] = true
		}
	}
	shadowed := overMounted(mounts)

	// reach[i]: the spot mounts[i] sits on is visible. 0 unknown, 1 yes,
	// 2 no, 3 in progress (a cycle counts as visible).
	reach := make([]uint8, len(mounts))
	var reachable func(i int) bool
	visible := func(i int) bool { return !covered[i] && reachable(i) }
	reachable = func(i int) bool {
		switch reach[i] {
		case 1, 3:
			return true
		case 2:
			return false
		}
		reach[i] = 3
		ok := !shadowed[i]
		m := mounts[i]
		if pi, found := byID[m.ParentID]; ok && found && m.ParentID != m.ID {
			if mounts[pi].MountPoint == m.MountPoint {
				ok = reachable(pi)
			} else {
				ok = visible(pi)
			}
		}
		if ok {
			reach[i] = 1
		} else {
			reach[i] = 2
		}
		return ok
	}

	out := make(map[string]MountStack)
	hasVisible := make(map[string]bool)
	for i, m := range mounts {
		st := out[m.MountPoint]
		if m.FSType == "autofs" {
			st.Automount = true
		}
		if visible(i) {
			st.Top = m
			st.Visible = true
			hasVisible[m.MountPoint] = true
		} else if !hasVisible[m.MountPoint] {
			st.Top = m
		}
		out[m.MountPoint] = st
	}
	return out
}

// overMounted marks the mounts that a later mount on the same parent
// covers from an ancestor directory: /mnt/a/data on / is hidden once
// another filesystem is mounted at /mnt/a on /, because lookups of
// /mnt/a/data then go through the new mount.
func overMounted(mounts []Mount) []bool {
	type key struct {
		parent int
		mp     string
	}
	last := make(map[key]int, len(mounts))
	for i, m := range mounts {
		last[key{m.ParentID, m.MountPoint}] = i
	}
	out := make([]bool, len(mounts))
	for i, m := range mounts {
		for p := m.MountPoint; p != "/" && strings.HasPrefix(p, "/"); {
			p = p[:strings.LastIndexByte(p, '/')]
			if p == "" {
				p = "/"
			}
			if j, ok := last[key{m.ParentID, p}]; ok && j > i && mounts[j].ID != m.ParentID {
				out[i] = true
				break
			}
		}
	}
	return out
}

// SelectDisks picks the watchable local disks from a mount table: the top
// of each visible, non-automount mount-point stack, of a DiskFSTypes type, not
// read-only at the superblock, not a ZFS snapshot, not under an excluded
// tree, and a directory. One mount is kept per device: among the
// preferred entries when prefer marks some, else among those with root
// "/" (or all, when none has it), the shortest mount point, ties going to
// the lexically smaller one. isDir is only called for mounts that passed
// every other filter. prefer may be nil. The result is sorted by mount
// point.
func SelectDisks(mounts []Mount, isDir func(path string) bool, prefer func(path string) bool) []Mount {
	stacks := Stacks(mounts)
	keys := make([]string, 0, len(stacks))
	for k := range stacks {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic isDir call order

	byDev := make(map[string][]Mount)
	var devs []string
	for _, mp := range keys {
		st := stacks[mp]
		if st.Automount || !st.Visible {
			continue
		}
		m := st.Top
		if !diskType(m) || !diskPath(m.MountPoint) || !isDir(m.MountPoint) {
			continue
		}
		if _, seen := byDev[m.Dev]; !seen {
			devs = append(devs, m.Dev)
		}
		byDev[m.Dev] = append(byDev[m.Dev], m)
	}

	out := make([]Mount, 0, len(devs))
	for _, dev := range devs {
		out = append(out, pickMount(byDev[dev], prefer))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MountPoint < out[j].MountPoint })
	return out
}

func diskType(m Mount) bool {
	if !slices.Contains(DiskFSTypes, m.FSType) || m.SuperRO {
		return false
	}
	return !(m.FSType == "zfs" && strings.Contains(m.Source, "@"))
}

func diskPath(p string) bool {
	if WindowsDrive(p) {
		return true
	}
	if !strings.HasPrefix(p, "/") || len(p) > MaxMountPointLen || strings.Contains(p, "|") {
		return false
	}
	for _, pre := range ExcludedMountPrefixes {
		if strings.HasPrefix(p, pre) {
			return false
		}
	}
	for _, seg := range ExcludedMountSegments {
		if strings.Contains(p, seg) {
			return false
		}
	}
	return true
}

// pickMount chooses one mount among those on the same device: among the
// preferred entries when prefer marks some, else among those with root
// "/" (all of them when none has it), the shortest mount point, ties going
// to the lexically smaller one.
func pickMount(group []Mount, prefer func(string) bool) Mount {
	var cands []Mount
	if prefer != nil {
		cands = filterMounts(group, func(m Mount) bool { return prefer(m.MountPoint) })
	}
	if len(cands) == 0 {
		cands = filterMounts(group, func(m Mount) bool { return m.Root == "/" })
	}
	if len(cands) == 0 {
		cands = group
	}
	best := cands[0]
	for _, m := range cands[1:] {
		if len(m.MountPoint) < len(best.MountPoint) ||
			(len(m.MountPoint) == len(best.MountPoint) && m.MountPoint < best.MountPoint) {
			best = m
		}
	}
	return best
}

func filterMounts(ms []Mount, keep func(Mount) bool) []Mount {
	var out []Mount
	for _, m := range ms {
		if keep(m) {
			out = append(out, m)
		}
	}
	return out
}

// DiskInventory reports disks as inventory items. Items carry no sizes or
// usage, so the inventory hash only changes when mounts change.
func DiskInventory(disks []Mount) []agentproto.InventoryItem {
	out := make([]agentproto.InventoryItem, 0, len(disks))
	for _, d := range disks {
		out = append(out, agentproto.InventoryItem{
			Kind:        "disk",
			Identity:    d.MountPoint,
			Display:     d.MountPoint,
			State:       "mounted",
			Description: d.FSType + " on " + d.Source,
		})
	}
	return out
}

// WindowsDrive reports whether p is a Windows drive root such as C:\ (the
// mount points the native mount list reports on Windows).
func WindowsDrive(p string) bool {
	return len(p) == 3 && p[1] == ':' && p[2] == '\\' &&
		(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z')
}
