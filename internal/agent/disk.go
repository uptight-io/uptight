package agent

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// FSStats is the part of statfs(2) a disk check uses. Type is the
// filesystem magic (f_type); 0 means unknown. BlockSize is f_frsize (f_bsize
// when f_frsize is 0), the unit of the block counts.
type FSStats struct {
	Type                                           int64
	BlockSize, Blocks, Bfree, Bavail, Files, Ffree uint64
}

// fsMagic maps the mount table's fstype to statfs's f_type, for the
// wrong-filesystem guard.
var fsMagic = map[string]int64{
	"ext2": 0xEF53, "ext3": 0xEF53, "ext4": 0xEF53, "xfs": 0x58465342, "btrfs": 0x9123683E,
	"zfs": 0x2FC12FC1, "vfat": 0x4D44, "f2fs": 0xF2F52010, "jfs": 0x3153464A,
}

// ErrStatfsUnsupported is the error of a Statfs that cannot measure on this
// platform (kept for callers that test for it).
var ErrStatfsUnsupported = errors.New("disk checks are supported on linux only")

// errNoMountTable is the mount error when Deps.MountInfoPath is empty.
var errNoMountTable = errors.New("no mount table configured")

// Timeouts of one statfs (disk check) and one stat (discovery) call. Tests
// shorten them.
var (
	statfsTimeout = 5 * time.Second
	dirTimeout    = 2 * time.Second
)

var errStillBlocked = errors.New("still blocked by an earlier call")

// bounded runs blocking syscalls with a timeout, at most one per key at a
// time: a call that hangs (a dead device or NFS server) keeps one goroutine,
// and later calls for the same key fail at once until it returns. The zero
// value is ready to use.
type bounded struct {
	mu       sync.Mutex
	inflight map[string]bool
}

// do runs f in a goroutine and waits for it, the timeout or ctx. It returns
// errStillBlocked without calling f when an earlier call for key has not
// returned yet.
func (b *bounded) do(ctx context.Context, key string, timeout time.Duration, f func() error) error {
	b.mu.Lock()
	if b.inflight == nil {
		b.inflight = map[string]bool{}
	}
	if b.inflight[key] {
		b.mu.Unlock()
		return errStillBlocked
	}
	b.inflight[key] = true
	b.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		err := f()
		b.mu.Lock()
		delete(b.inflight, key)
		b.mu.Unlock()
		done <- err
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return fmt.Errorf("timed out after %s", timeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// thresholds returns s with each pair that breaks 1 <= warn < crit <= 100
// replaced by the default pair; nil gives the defaults.
func thresholds(s *agentproto.DiskSpec) agentproto.DiskSpec {
	def := agentproto.DefaultDiskSpec
	if s == nil {
		return def
	}
	out := *s
	valid := func(w, c int) bool { return 1 <= w && w < c && c <= 100 }
	if !valid(out.WarnPct, out.CritPct) {
		out.WarnPct, out.CritPct = def.WarnPct, def.CritPct
	}
	if !valid(out.InodeWarnPct, out.InodeCritPct) {
		out.InodeWarnPct, out.InodeCritPct = def.InodeWarnPct, def.InodeCritPct
	}
	return out
}

// dfPct is df's use percentage, used*100/(used+avail) rounded up, in
// overflow-safe integer arithmetic. It is 0 when used+avail is 0.
func dfPct(used, avail uint64) int {
	total, carry := bits.Add64(used, avail, 0)
	if carry != 0 {
		used, avail = used/2, avail/2
		total = used + avail
	}
	if total == 0 {
		return 0
	}
	hi, lo := bits.Mul64(used, 100)
	q, r := bits.Div64(hi, lo, total) // used <= total, so hi < total
	if r != 0 {
		q++
	}
	return int(q)
}

// mulSat is a*b, saturated at the largest uint64.
func mulSat(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

func level(pct, warn, crit int) check.Status {
	switch {
	case pct >= crit:
		return check.StatusDown
	case pct >= warn:
		return check.StatusWarning
	}
	return check.StatusUp
}

// humanBytes formats used, size and avail in one unit chosen by size:
// MiB below 1 GiB, GiB below 1 TiB, otherwise TiB.
func humanBytes(size uint64) (float64, string) {
	switch {
	case size < 1<<30:
		return 1 << 20, "MiB"
	case size < 1<<40:
		return 1 << 30, "GiB"
	}
	return 1 << 40, "TiB"
}

// diskResult turns one statfs answer for m into a check result.
func diskResult(m discover.Mount, st FSStats, th agentproto.DiskSpec) check.Result {
	used := uint64(0)
	if st.Bfree <= st.Blocks {
		used = st.Blocks - st.Bfree
	}
	avail := st.Bavail
	if used == 0 && avail == 0 {
		return check.Result{Status: check.StatusUnknown, Message: m.MountPoint + " reports no capacity"}
	}
	d := &check.DiskInfo{
		Mount:      m.MountPoint,
		FSType:     m.FSType,
		Device:     m.Source,
		SizeBytes:  mulSat(st.Blocks, st.BlockSize),
		UsedBytes:  mulSat(used, st.BlockSize),
		AvailBytes: mulSat(avail, st.BlockSize),
		UsedPct:    dfPct(used, avail),
	}
	if st.Files > 0 && m.FSType != "zfs" { // btrfs and vfat report no inodes; zfs's are synthetic
		iused := uint64(0)
		if st.Ffree <= st.Files {
			iused = st.Files - st.Ffree
		}
		d.InodesUsedPct = new(dfPct(iused, st.Ffree))
	}

	div, unit := humanBytes(d.SizeBytes)
	msg := fmt.Sprintf("%s %d%% used (%.1f of %.1f %s, %.1f %s free)", m.MountPoint, d.UsedPct,
		float64(d.UsedBytes)/div, float64(d.SizeBytes)/div, unit, float64(d.AvailBytes)/div, unit)
	status := level(d.UsedPct, th.WarnPct, th.CritPct)
	if d.InodesUsedPct != nil {
		is := level(*d.InodesUsedPct, th.InodeWarnPct, th.InodeCritPct)
		if is != check.StatusUp && check.Worst(status, is) == is { // the inodes drive the status
			msg += fmt.Sprintf(", inodes %d%% used", *d.InodesUsedPct)
			status = is
		}
	}
	return check.Result{Status: status, Message: msg, Disk: d}
}

// updateMounts replaces the mount table. err is why it could not be read.
func (o *Observer) updateMounts(ms []discover.Mount, err error) {
	now := o.now()
	var stacks map[string]discover.MountStack
	if err == nil {
		stacks = discover.Stacks(ms)
	}
	o.mu.Lock()
	o.mounts, o.mountErr, o.mountsAt = stacks, err, now
	o.mu.Unlock()
}

// lookupMount returns what is mounted at path. why is non-empty when the
// mount table cannot be trusted.
func (o *Observer) lookupMount(path string) (s discover.MountStack, ok bool, why string) {
	o.mu.RLock()
	stacks, err, at := o.mounts, o.mountErr, o.mountsAt
	o.mu.RUnlock()
	switch {
	case err != nil:
		return s, false, "mount table unavailable: " + err.Error()
	case at.IsZero():
		return s, false, "no mount table yet"
	case o.StaleAfter > 0 && o.now().Sub(at) > o.StaleAfter:
		return s, false, "mount table stale since " + at.Format(time.RFC3339)
	}
	s, ok = stacks[path]
	return s, ok, ""
}

func (o *Observer) statfs() func(string) (FSStats, error) {
	if o.Statfs != nil {
		return o.Statfs
	}
	return Statfs
}

// diskChecker measures the filesystem mounted at mount. It never runs a
// command and only calls statfs(2) on a mount point the mount table lists.
func diskChecker(o *Observer, mount string, th agentproto.DiskSpec) check.Checker {
	return checkerFunc(func(ctx context.Context) check.Result {
		start := time.Now()
		s, ok, why := o.lookupMount(mount)
		switch {
		case why != "":
			return unknown(why)
		case !ok:
			return check.Result{Status: check.StatusDown, Message: mount + " not mounted", At: start}
		case !s.Visible:
			// statfs(mount) would resolve through the covering mount.
			return unknown(mount + " is hidden by a mount above it")
		case s.Automount:
			// statfs would trigger the automount.
			return unknown(mount + " is an automount point; the agent does not measure it")
		}
		statfs := o.statfs()
		var st FSStats
		err := o.calls.do(ctx, "statfs:"+mount, statfsTimeout, func() error {
			v, err := statfs(mount)
			st = v
			return err
		})
		latency := time.Since(start)
		if err != nil {
			return unknown("statfs " + mount + ": " + err.Error())
		}
		if want, known := fsMagic[s.Top.FSType]; known && st.Type != 0 && st.Type != want {
			// Unmounted (or replaced) since the table was read: statfs
			// measured another filesystem.
			return unknown(mount + " changed since the mount table was read")
		}
		r := diskResult(s.Top, st, th)
		r.At, r.Latency = start, latency
		return r
	})
}

// selectDisks picks the watchable disks from ms. Each directory test is a
// stat through b with dirTimeout: a mount whose stat hangs or fails with
// anything but ENOENT/ENOTDIR is kept, so its check reports the problem.
func selectDisks(ctx context.Context, b *bounded, isDir func(string) (bool, error), ms []discover.Mount, prefer func(string) bool) []discover.Mount {
	return discover.SelectDisks(ms, func(p string) bool {
		var dir bool
		err := b.do(ctx, "stat:"+p, dirTimeout, func() error {
			d, err := isDir(p)
			dir = d
			return err
		})
		switch {
		case err == nil:
			return dir
		case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENOTDIR):
			return false
		}
		return true
	}, prefer)
}

// statIsDir reports whether path is a directory.
func statIsDir(path string) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return fi.IsDir(), nil
}

// defaultMountInfo is Deps.MountInfoPath's default: the real mount table.
const defaultMountInfo = "/proc/self/mountinfo"

// readMounts reads the mount table at path; an empty path is
// errNoMountTable.
func readMounts(path string) ([]discover.Mount, error) {
	if path == "" {
		return nil, errNoMountTable
	}
	// macOS, Windows and the BSDs have no mountinfo: the OS lists mounts
	// (for the real mount table; a test's fixture file is read as is).
	if path == defaultMountInfo {
		if ms, native, err := nativeMounts(); native {
			return ms, err
		}
	}
	return discover.ReadMountInfo(path)
}

// diskSeen is when a mount point was first seen on its current device.
type diskSeen struct {
	dev   string
	since time.Time
}

// preferDisk reports whether mount point p is already in use: assigned, or
// in the last inventory.
func (a *Agent) preferDisk(p string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.diskTargets[p] {
		return true
	}
	for _, d := range a.lastDisks {
		if d.MountPoint == p {
			return true
		}
	}
	return false
}

// settleDisks drops the disks that appeared after the first pass and have
// not been seen on the same device for long_running yet. Assigned disks are
// reported at once.
func (a *Agent) settleDisks(sel []discover.Mount) []discover.Mount {
	now := a.deps.Now()
	wait := positive(a.cfg.LongRunning.Duration, defaultLongRunning)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.diskSeen == nil {
		a.diskSeen = map[string]diskSeen{}
	}
	present := make(map[string]bool, len(sel))
	out := make([]discover.Mount, 0, len(sel))
	for _, m := range sel {
		present[m.MountPoint] = true
		s, ok := a.diskSeen[m.MountPoint]
		if !ok || s.dev != m.Dev {
			s = diskSeen{dev: m.Dev}
			if a.diskPrimed {
				s.since = now
			}
			a.diskSeen[m.MountPoint] = s
		}
		if a.diskTargets[m.MountPoint] || now.Sub(s.since) >= wait {
			out = append(out, m)
		}
	}
	for mp := range a.diskSeen {
		if !present[mp] {
			delete(a.diskSeen, mp)
		}
	}
	a.diskPrimed = true
	return out
}
