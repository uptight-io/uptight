package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// fakeStatfs answers statfs from st/err. When block is set, a call waits
// for it to be closed first.
type fakeStatfs struct {
	mu    sync.Mutex
	st    FSStats
	err   error
	calls int
	block chan struct{}
}

func (f *fakeStatfs) statfs(string) (FSStats, error) {
	f.mu.Lock()
	f.calls++
	blk := f.block
	f.mu.Unlock()
	if blk != nil {
		<-blk
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, f.err
}

func (f *fakeStatfs) set(st FSStats) { f.mu.Lock(); f.st = st; f.mu.Unlock() }

func (f *fakeStatfs) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

// fortyPct is a 1000-block filesystem with 40% used.
var fortyPct = FSStats{BlockSize: 4096, Blocks: 1000, Bfree: 600, Bavail: 600}

// mountsOf builds a mount table: "/" first, then each mount point on it.
// Each entry is "mountpoint fstype".
func mountsOf(entries ...string) []discover.Mount {
	ms := []discover.Mount{{ID: 1, ParentID: 0, Dev: "253:0", Root: "/", MountPoint: "/", FSType: "ext4", Source: "/dev/vda1"}}
	for i, e := range entries {
		mp, fs, _ := strings.Cut(e, " ")
		parent := 1
		if ms[len(ms)-1].MountPoint == mp {
			parent = ms[len(ms)-1].ID // stacked on the previous entry
		}
		ms = append(ms, discover.Mount{ID: i + 2, ParentID: parent, Dev: fmt.Sprintf("253:%d", i+1),
			Root: "/", MountPoint: mp, FSType: fs, Source: "/dev/vd" + string(rune('b'+i))})
	}
	return ms
}

func diskObserver(f *fakeStatfs, ms []discover.Mount) *Observer {
	o := &Observer{Statfs: f.statfs}
	o.updateMounts(ms, nil)
	return o
}

func diskCheck(t *testing.T, o *Observer, target string) check.Checker {
	t.Helper()
	c, err := BuildChecker(agentproto.CheckSpec{Name: "h:disk:data", Kind: "disk", Target: target}, o, nil, ProbeConfig{})
	require.NoError(t, err)
	return c
}

func TestDiskResultThresholds(t *testing.T) {
	m := discover.Mount{Dev: "253:1", Root: "/", MountPoint: "/var", FSType: "xfs", Source: "/dev/mapper/vg0-var"}
	data := m
	data.MountPoint = "/data"
	zfs := m
	zfs.FSType = "zfs"
	row1 := FSStats{BlockSize: 4096, Blocks: 13107200, Bfree: 1258291, Bavail: 1258291, Files: 3276800, Ffree: 2949120}
	with := func(st FSStats, f func(*FSStats)) FSStats { f(&st); return st }
	row4 := FSStats{BlockSize: 1048576, Blocks: 1000, Bfree: 158, Bavail: 158}
	row7 := FSStats{BlockSize: 4096, Blocks: 536870912, Bfree: 134217728, Bavail: 134217728}

	cases := []struct {
		name      string
		m         discover.Mount
		st        FSStats
		th        *agentproto.DiskSpec
		status    check.Status
		msg       string
		msgSuffix string
		noInodes  bool
	}{
		{name: "warning", m: m, st: row1, status: check.StatusWarning, msg: "/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)"},
		{name: "inodes down", m: m, st: with(row1, func(s *FSStats) { s.Ffree = 98304 }), status: check.StatusDown,
			msg: "/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free), inodes 97% used"},
		{name: "inodes tie", m: m, st: with(row1, func(s *FSStats) { s.Ffree = 327680 }), status: check.StatusWarning,
			msgSuffix: ", inodes 90% used"},
		{name: "df boundary", m: data, st: row4, status: check.StatusWarning, msg: "/data 85% used (842.0 of 1000.0 MiB, 158.0 MiB free)", noInodes: true},
		{name: "reserved blocks", m: data, st: with(row4, func(s *FSStats) { s.Bfree, s.Bavail = 100, 50 }), status: check.StatusDown,
			msg: "/data 95% used (900.0 of 1000.0 MiB, 50.0 MiB free)", noInodes: true},
		{name: "btrfs no inodes", m: m, st: with(row1, func(s *FSStats) { s.Files, s.Ffree = 0, 0 }), status: check.StatusWarning,
			msg: "/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)", noInodes: true},
		{name: "tib up", m: data, st: row7, status: check.StatusUp, msg: "/data 75% used (1.5 of 2.0 TiB, 0.5 TiB free)", noInodes: true},
		{name: "custom thresholds", m: data, st: row7, th: &agentproto.DiskSpec{WarnPct: 70, CritPct: 80, InodeWarnPct: 85, InodeCritPct: 95},
			status: check.StatusWarning, noInodes: true},
		{name: "no capacity", m: data, st: FSStats{BlockSize: 4096}, status: check.StatusUnknown, msg: "/data reports no capacity"},
		{name: "zfs inodes ignored", m: zfs, st: with(row1, func(s *FSStats) { s.Files, s.Ffree = 1000, 10 }), status: check.StatusWarning, noInodes: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			th := agentproto.DefaultDiskSpec
			if c.th != nil {
				th = *c.th
			}
			r := diskResult(c.m, c.st, th)
			require.Equal(t, c.status, r.Status, r.Message)
			if c.msg != "" {
				require.Equal(t, c.msg, r.Message)
			}
			if c.msgSuffix != "" {
				require.True(t, strings.HasSuffix(r.Message, c.msgSuffix), r.Message)
			}
			if c.status == check.StatusUnknown {
				return
			}
			require.NotNil(t, r.Disk)
			if c.noInodes {
				require.NotContains(t, r.Message, "inodes")
				require.Nil(t, r.Disk.InodesUsedPct)
			}
		})
	}

	r := diskResult(m, row1, agentproto.DefaultDiskSpec)
	require.Equal(t, &check.DiskInfo{Mount: "/var", FSType: "xfs", Device: "/dev/mapper/vg0-var",
		SizeBytes: 53687091200, UsedBytes: 48533131264, AvailBytes: 5153959936, UsedPct: 91, InodesUsedPct: new(10)}, r.Disk)
}

func TestDfPct(t *testing.T) {
	cases := []struct {
		used, avail uint64
		want        int
	}{
		{0, 0, 0}, {1, 999, 1}, {500, 500, 50}, {842, 158, 85}, {999, 1, 100},
		{math.MaxUint64 / 2, math.MaxUint64 / 2, 50},
		{1, math.MaxUint64 - 1, 1},
		{math.MaxUint64, math.MaxUint64, 50},
	}
	for _, c := range cases {
		require.Equal(t, c.want, dfPct(c.used, c.avail), "dfPct(%d, %d)", c.used, c.avail)
	}
}

func diskSpec(warn, crit, iwarn, icrit int) agentproto.DiskSpec {
	return agentproto.DiskSpec{WarnPct: warn, CritPct: crit, InodeWarnPct: iwarn, InodeCritPct: icrit}
}

func TestThresholdsFallBack(t *testing.T) {
	require.Equal(t, agentproto.DefaultDiskSpec, thresholds(nil))
	require.Equal(t, diskSpec(85, 95, 70, 75), thresholds(new(diskSpec(90, 80, 70, 75))))
	require.Equal(t, agentproto.DefaultDiskSpec, thresholds(new(diskSpec(0, 0, 0, 0))))
	require.Equal(t, diskSpec(85, 95, 85, 95), thresholds(new(diskSpec(50, 101, 85, 95))))
}

func TestDiskCheckerNotMounted(t *testing.T) {
	f := &fakeStatfs{st: fortyPct}
	o := diskObserver(f, mountsOf())
	r := diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status, r.Message)
	require.Equal(t, "/data not mounted", r.Message)
	require.Zero(t, f.count())
}

func TestDiskCheckerMountTableUnavailable(t *testing.T) {
	f := &fakeStatfs{st: fortyPct}
	o := &Observer{Statfs: f.statfs}
	r := diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "no mount table yet", r.Message)

	o.updateMounts(nil, errors.New("open /proc/self/mountinfo: no such file or directory"))
	r = diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "mount table unavailable: open /proc/self/mountinfo: no such file or directory", r.Message)
	require.Zero(t, f.count())
}

func TestDiskCheckerStaleMounts(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)}
	f := &fakeStatfs{st: fortyPct}
	o := &Observer{Statfs: f.statfs, StaleAfter: time.Second, Now: c.now}
	o.updateMounts(mountsOf("/data xfs"), nil)
	ck := diskCheck(t, o, "/data")
	require.Equal(t, check.StatusUp, ck.Run(context.Background()).Status)
	c.add(2 * time.Second)
	r := ck.Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "mount table stale since 2026-11-10T12:00:00Z", r.Message)
	require.True(t, strings.HasPrefix(r.Message, "mount table stale since "))
}

func TestDiskCheckerHungStatfs(t *testing.T) {
	old := statfsTimeout
	statfsTimeout = 50 * time.Millisecond
	t.Cleanup(func() { statfsTimeout = old })
	release := make(chan struct{})
	f := &fakeStatfs{st: fortyPct, block: release}
	o := diskObserver(f, mountsOf("/data xfs"))
	ck := diskCheck(t, o, "/data")
	ctx := context.Background()

	r := ck.Run(ctx)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "statfs /data: timed out after 50ms", r.Message)
	r = ck.Run(ctx)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "statfs /data: still blocked by an earlier call", r.Message)
	// An assignment rebuild builds a new checker; the old call still blocks.
	r = diskCheck(t, o, "/data").Run(ctx)
	require.Equal(t, "statfs /data: still blocked by an earlier call", r.Message)
	require.Equal(t, 1, f.count())

	close(release)
	require.Eventually(t, func() bool {
		return ck.Run(ctx).Status != check.StatusUnknown
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, 2, f.count())
}

func TestDiskCheckerStatfsError(t *testing.T) {
	f := &fakeStatfs{err: syscall.EACCES}
	o := diskObserver(f, mountsOf("/data xfs"))
	r := diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "statfs /data: permission denied", r.Message)
}

func TestDiskCheckerHiddenMount(t *testing.T) {
	f := &fakeStatfs{st: fortyPct}
	ms := []discover.Mount{
		{ID: 1, ParentID: 0, Dev: "253:0", Root: "/", MountPoint: "/", FSType: "ext4", Source: "/dev/vda1"},
		{ID: 2, ParentID: 1, Dev: "253:1", Root: "/", MountPoint: "/mnt/a/data", FSType: "ext4", Source: "/dev/vdb"},
		{ID: 3, ParentID: 1, Dev: "253:2", Root: "/", MountPoint: "/mnt/a", FSType: "ext4", Source: "/dev/vdc"},
	}
	o := diskObserver(f, ms)
	r := diskCheck(t, o, "/mnt/a/data").Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "/mnt/a/data is hidden by a mount above it", r.Message)
	require.Zero(t, f.count())

	r = diskCheck(t, o, "/mnt/a").Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
}

func TestDiskCheckerAutofsNoStatfs(t *testing.T) {
	for name, ms := range map[string][]discover.Mount{
		"autofs only": mountsOf("/data autofs"),
		"autofs+ext4": mountsOf("/data autofs", "/data ext4"),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeStatfs{st: fortyPct}
			o := diskObserver(f, ms)
			r := diskCheck(t, o, "/data").Run(context.Background())
			require.Equal(t, check.StatusUnknown, r.Status)
			require.Equal(t, "/data is an automount point; the agent does not measure it", r.Message)
			require.Zero(t, f.count())
		})
	}
}

func TestDiskCheckerFSTypeChanged(t *testing.T) {
	f := &fakeStatfs{st: fortyPct}
	f.st.Type = 0xEF53
	o := diskObserver(f, mountsOf("/data xfs"))
	r := diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "/data changed since the mount table was read", r.Message)

	f.st.Type = 0x58465342
	r = diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.Equal(t, "xfs", r.Disk.FSType)

	o.updateMounts(mountsOf("/data nfs4"), nil)
	f.st.Type = 0x6969
	r = diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.Equal(t, "nfs4", r.Disk.FSType)
}

// cmdRunner fails the test when the disk checker asks it to run anything.
type cmdRunner struct{ t *testing.T }

func (r cmdRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	r.t.Errorf("disk check ran a command: %s %v", cmd.Name, cmd.Args)
	return nil, errors.New("no commands")
}

func TestDiskCheckerRunsNoCommand(t *testing.T) {
	f := &fakeStatfs{st: fortyPct}
	o := diskObserver(f, mountsOf("/data xfs"))
	o.Runner = cmdRunner{t}
	r := diskCheck(t, o, "/data").Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.Equal(t, "/data 40% used (1.6 of 3.9 MiB, 2.3 MiB free)", r.Message)
	require.Equal(t, 1, f.count())
}

// TestStatfsRootAnyOS measures the root filesystem on every platform: statfs(2)
// on Linux, the OS's own call elsewhere.
func TestStatfsRootAnyOS(t *testing.T) {
	root := "/"
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	st, err := Statfs(root)
	require.NoError(t, err)
	require.Positive(t, st.BlockSize)
	require.Positive(t, st.Blocks)
	require.LessOrEqual(t, st.Bavail, st.Blocks)
	require.LessOrEqual(t, st.Bfree, st.Blocks)
}

const hostMountInfo = "discover/testdata/mountinfo/host.txt"

func alwaysDir(string) (bool, error) { return true, nil }

func diskIdentities(items []agentproto.InventoryItem) []string {
	var out []string
	for _, it := range items {
		if it.Kind == "disk" {
			out = append(out, it.Identity)
		}
	}
	return out
}

func (a *Agent) inv() ([]agentproto.InventoryItem, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inventory, a.invHash
}

// writeMountInfo writes base (a fixture file) to path, without the lines
// whose mount point is in drop, followed by extra lines.
func writeMountInfo(t *testing.T, path, base string, drop []string, extra ...string) {
	t.Helper()
	raw, err := os.ReadFile(base)
	require.NoError(t, err)
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		f := strings.Fields(l)
		skip := false
		for _, d := range drop {
			if len(f) > 4 && f[4] == d {
				skip = true
			}
		}
		if !skip {
			lines = append(lines, l)
		}
	}
	lines = append(lines, extra...)
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
}

func TestDiscoverReportsDisks(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	deps := fx.deps
	deps.MountInfoPath = hostMountInfo
	deps.IsDir = alwaysDir
	res, err := Discover(context.Background(), fx.cfg, deps)
	require.NoError(t, err)
	items := res.Inventory
	require.Equal(t, []string{"/", "/boot", "/boot/efi", "/mnt/My Data", "/var"}, diskIdentities(items))
	for _, it := range items {
		if it.Kind == "disk" && it.Identity == "/var" {
			require.Equal(t, "mounted", it.State)
			require.Equal(t, "xfs on /dev/mapper/vg0-var", it.Description)
			require.Equal(t, "/var", it.Display)
		}
	}

	deps.MountInfoPath = ""
	res, err = Discover(context.Background(), fx.cfg, deps)
	require.NoError(t, err)
	items = res.Inventory
	require.Empty(t, diskIdentities(items))
}

func TestDiscoverHungIsDir(t *testing.T) {
	captureLogs(t)
	old := dirTimeout
	dirTimeout = 50 * time.Millisecond
	t.Cleanup(func() { dirTimeout = old })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var mu sync.Mutex
	varCalls := 0
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.MountInfoPath = hostMountInfo
	fx.deps.IsDir = func(p string) (bool, error) {
		if p == "/var" {
			mu.Lock()
			varCalls++
			mu.Unlock()
			<-release
		}
		return true, nil
	}
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	for range 2 {
		a.discover(context.Background())
		items, _ := a.inv()
		require.Contains(t, diskIdentities(items), "/var")
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, varCalls)
}

func TestDiscoverIsDirEIOKeepsMount(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.MountInfoPath = hostMountInfo
	fx.deps.IsDir = func(p string) (bool, error) {
		switch p {
		case "/var":
			return false, &os.PathError{Op: "stat", Path: p, Err: syscall.EIO}
		case "/boot":
			return false, &os.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
		}
		return true, nil
	}
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	items, _ := a.inv()
	ids := diskIdentities(items)
	require.Contains(t, ids, "/var")
	require.NotContains(t, ids, "/boot")
	require.Contains(t, ids, "/boot/efi")
}

func TestObserveKeepsMountsOnProcfsError(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.ProcFS.Root = filepath.Join(t.TempDir(), "missing")
	fx.deps.MountInfoPath = hostMountInfo
	f := &fakeStatfs{st: fortyPct}
	fx.deps.Statfs = f.statfs
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	_, ok := a.observe(context.Background())
	require.False(t, ok)
	r := diskCheck(t, a.obs, "/var").Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
}

func TestDiscoverInventoryHashStable(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	path := filepath.Join(t.TempDir(), "mountinfo")
	writeMountInfo(t, path, hostMountInfo, nil)
	fx.deps.MountInfoPath = path
	fx.deps.IsDir = alwaysDir
	f := &fakeStatfs{st: fortyPct}
	fx.deps.Statfs = f.statfs
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	ctx := context.Background()

	a.discover(ctx)
	items, h := a.inv()
	require.Len(t, diskIdentities(items), 5)
	f.set(FSStats{BlockSize: 4096, Blocks: 1000, Bfree: 10, Bavail: 10})
	a.discover(ctx)
	_, h2 := a.inv()
	require.Equal(t, h, h2, "usage does not change the inventory")

	require.NoError(t, os.Remove(path))
	a.discover(ctx)
	items, h3 := a.inv()
	require.Equal(t, h, h3, "an unreadable mount table keeps the previous disks")
	require.Len(t, diskIdentities(items), 5)

	writeMountInfo(t, path, hostMountInfo, []string{"/var"})
	a.discover(ctx)
	items, h4 := a.inv()
	require.NotEqual(t, h, h4)
	require.NotContains(t, diskIdentities(items), "/var")
}

func TestDiscoverDiskSettleDelay(t *testing.T) {
	captureLogs(t)
	c := &clock{t: time.Now()}
	fx := newFixture(t, "https://127.0.0.1:1", "")
	path := filepath.Join(t.TempDir(), "mountinfo")
	writeMountInfo(t, path, hostMountInfo, nil)
	fx.deps.MountInfoPath = path
	fx.deps.IsDir = alwaysDir
	fx.deps.Now = c.now
	fx.deps.Statfs = (&fakeStatfs{st: fortyPct}).statfs
	fx.cfg.LongRunning.Duration = 5 * time.Minute
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	t.Cleanup(a.sched.Stop)
	ctx := context.Background()
	disks := func() []string {
		a.discover(ctx)
		items, _ := a.inv()
		return diskIdentities(items)
	}

	require.Equal(t, []string{"/", "/boot", "/boot/efi", "/mnt/My Data", "/var"}, disks(), "first pass reports at once")

	dataLine := "70 28 253:9 / /data rw,relatime shared:50 - xfs /dev/mapper/vg0-new rw"
	writeMountInfo(t, path, hostMountInfo, nil, dataLine)
	require.NotContains(t, disks(), "/data")
	c.add(4 * time.Minute)
	require.NotContains(t, disks(), "/data")
	c.add(time.Minute)
	require.Contains(t, disks(), "/data")

	snapLine := "71 28 253:10 / /mnt/snap rw,relatime shared:51 - ext4 /dev/mapper/vg0-snap rw"
	writeMountInfo(t, path, hostMountInfo, nil, dataLine, snapLine)
	require.NotContains(t, disks(), "/mnt/snap")
	c.add(3 * time.Minute)
	writeMountInfo(t, path, hostMountInfo, nil, dataLine)
	require.NotContains(t, disks(), "/mnt/snap")
	writeMountInfo(t, path, hostMountInfo, nil, dataLine, snapLine)
	require.NotContains(t, disks(), "/mnt/snap", "the timer restarts when a mount comes back")
	c.add(4 * time.Minute)
	require.NotContains(t, disks(), "/mnt/snap")
	c.add(time.Minute)
	require.Contains(t, disks(), "/mnt/snap")

	a.applyAssignment(agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: "web-1:disk:srv", Kind: "disk", Target: "/srv", IntervalMS: 60000, TimeoutMS: 10000},
	}})
	srvLine := "72 28 253:11 / /srv rw,relatime shared:52 - ext4 /dev/mapper/vg0-srv rw"
	writeMountInfo(t, path, hostMountInfo, nil, dataLine, snapLine, srvLine)
	require.Contains(t, disks(), "/srv", "an assigned disk is reported at once")
}

func TestDiscoverPrefersPreviousMount(t *testing.T) {
	captureLogs(t)
	c := &clock{t: time.Now()}
	fx := newFixture(t, "https://127.0.0.1:1", "")
	path := filepath.Join(t.TempDir(), "mountinfo")
	base := "discover/testdata/mountinfo/btrfs.txt"
	writeMountInfo(t, path, base, nil)
	fx.deps.MountInfoPath = path
	fx.deps.IsDir = alwaysDir
	fx.deps.Now = c.now
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	ctx := context.Background()

	a.discover(ctx)
	items, _ := a.inv()
	require.Contains(t, diskIdentities(items), "/")

	writeMountInfo(t, path, base, nil, "70 28 0:31 / /mnt/btr_pool rw,relatime shared:50 - btrfs /dev/nvme0n1p2 rw,subvolid=5,subvol=/")
	a.discover(ctx)
	c.add(6 * time.Minute)
	a.discover(ctx)
	items, _ = a.inv()
	ids := diskIdentities(items)
	require.Contains(t, ids, "/")
	require.NotContains(t, ids, "/mnt/btr_pool")
}

func TestBuildInventoryDisksFirst(t *testing.T) {
	ms, err := discover.ReadMountInfo(hostMountInfo)
	require.NoError(t, err)
	disks := discover.SelectDisks(ms, func(string) bool { return true }, nil)
	require.Len(t, disks, 5)
	units := make([]discover.Unit, 2100)
	for i := range units {
		units[i] = discover.Unit{Name: fmt.Sprintf("u%04d.service", i), Load: "loaded", Active: "active", Sub: "running"}
	}
	inv := buildInventory(observation{}, units, disks, nil)
	n := 0
	for i, it := range inv {
		if it.Kind == "disk" {
			n++
			require.Less(t, i, 2000, "disk %s at index %d", it.Identity, i)
		}
	}
	require.Equal(t, 5, n)
}

func TestObserveFeedsDiskChecker(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	path := filepath.Join(t.TempDir(), "mountinfo")
	writeMountInfo(t, path, hostMountInfo, nil)
	fx.deps.MountInfoPath = path
	fx.deps.Statfs = (&fakeStatfs{st: fortyPct}).statfs
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	ctx := context.Background()

	_, ok := a.observe(ctx)
	require.True(t, ok)
	ck := diskCheck(t, a.obs, "/var")
	r := ck.Run(ctx)
	require.Contains(t, []check.Status{check.StatusUp, check.StatusWarning}, r.Status, r.Message)

	writeMountInfo(t, path, hostMountInfo, []string{"/var"})
	_, ok = a.observe(ctx)
	require.True(t, ok)
	r = ck.Run(ctx)
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "/var not mounted", r.Message)
}

func TestHandleResultCarriesDisk(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.handleResult("h:disk:var", check.Result{Status: check.StatusWarning, Disk: &check.DiskInfo{Mount: "/var", UsedPct: 91}})
	msgs, _, err := a.buf.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	require.NotNil(t, msgs[0].Disk)
	require.Equal(t, "/var", msgs[0].Disk.Mount)
	require.Equal(t, 91, msgs[0].Disk.UsedPct)
}
