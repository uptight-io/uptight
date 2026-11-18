package hostres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

var readAt = time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)

func TestReadHost(t *testing.T) {
	root := fixture(t, "host")
	s := Read(Detect(root, false), readAt)
	require.Equal(t, readAt, s.At)
	require.Equal(t, &CPUReading{Busy: 1500, Total: 10000, CPUs: 4}, s.CPU)
	require.Equal(t, &MemReading{Used: 7816840192, Total: 8589934592}, s.Mem)
	require.NotNil(t, s.OOMKills)
	require.Equal(t, uint64(3), *s.OOMKills)
	require.Equal(t, map[string]uint64{"sda": 1000, "nvme0n1": 200, "dm-0": 800}, s.IOTicks)
	require.Equal(t, map[string]uint64{"cpu": 1000000, "memory": 2000000, "io": 3000000}, s.Pressure)
	require.Empty(t, s.Errs)
}

func TestReadHostZFSArc(t *testing.T) {
	s := Read(Detect(fixture(t, "zfs"), false), readAt)
	require.Equal(t, &MemReading{Used: 5632000000, Total: 10240000000}, s.Mem)
	require.Empty(t, s.Errs)

	// Without arcstats nothing changes.
	s = Read(Detect(fixture(t, "host"), false), readAt)
	require.Equal(t, &MemReading{Used: 7816840192, Total: 8589934592}, s.Mem)

	// An unreadable arcstats is ignored.
	root := copyTree(t, "zfs")
	arc := filepath.Join(root, "proc/spl/kstat/zfs/arcstats")
	require.NoError(t, os.Remove(arc))
	require.NoError(t, os.Mkdir(arc, 0o755))
	s = Read(Detect(root, false), readAt)
	require.Equal(t, &MemReading{Used: 9216000000, Total: 10240000000}, s.Mem)
	require.Empty(t, s.Errs)

	// ARC never makes available exceed MemTotal.
	root = copyTree(t, "zfs")
	writeFiles(t, root, map[string]string{"proc/meminfo": "MemTotal:       10000000 kB\nMemAvailable:    9000000 kB\n"})
	s = Read(Detect(root, false), readAt)
	require.Equal(t, &MemReading{Used: 0, Total: 10240000000}, s.Mem)
}

func TestReadKeepsMonotonic(t *testing.T) {
	s := Read(Detect(fixture(t, "host"), false), time.Now())
	require.Contains(t, s.At.String(), "m=")
}

func TestReadBionicNoPSI(t *testing.T) {
	s := Read(Detect(fixture(t, "bionic"), false), readAt)
	require.NotNil(t, s.Pressure)
	require.Empty(t, s.Pressure)
	require.Empty(t, s.Errs)
	require.NotNil(t, s.CPU)
	require.NotNil(t, s.Mem)
	require.NotEmpty(t, s.IOTicks)
}

func TestReadPressureUnsupported(t *testing.T) {
	root := copyTree(t, "host")
	p := filepath.Join(root, "proc/pressure/cpu")
	require.NoError(t, os.Remove(p))
	require.NoError(t, os.Mkdir(p, 0o755))
	s := Read(Detect(root, false), readAt)
	require.NotContains(t, s.Pressure, "cpu")
	require.Contains(t, s.Pressure, "memory")
	require.Empty(t, s.Errs)
}

func TestReadCgroupV2(t *testing.T) {
	s := Read(Detect(fixture(t, "cgroup2"), true), readAt)
	require.Equal(t, &CPUReading{Busy: 5000000, CPUs: 2, Limited: true}, s.CPU)
	require.Equal(t, &MemReading{Used: 488636416, Total: 536870912, Limited: true}, s.Mem)
	require.NotNil(t, s.OOMKills)
	require.Equal(t, uint64(2), *s.OOMKills)
	require.Equal(t, map[string]uint64{"cpu": 100, "memory": 100, "io": 100}, s.Pressure)
	require.Equal(t, map[string]uint64{"sda": 1000, "nvme0n1": 200, "dm-0": 800}, s.IOTicks)
	require.Empty(t, s.Errs)

	read := func(t *testing.T, files map[string]string, remove ...string) Sample {
		t.Helper()
		root := copyTree(t, "cgroup2")
		writeFiles(t, root, files)
		for _, r := range remove {
			require.NoError(t, os.Remove(filepath.Join(root, r)))
		}
		return Read(Detect(root, true), readAt)
	}

	t.Run("unlimited cpu uses cpuset", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/cpu.max": "max 100000\n"})
		require.Equal(t, &CPUReading{Busy: 5000000, CPUs: 4}, s.CPU)
	})
	t.Run("unlimited cpu without cpuset uses /proc/stat", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/cpu.max": "max 100000\n"}, "sys/fs/cgroup/cpuset.cpus.effective")
		require.Equal(t, &CPUReading{Busy: 5000000, CPUs: 4}, s.CPU)
	})
	t.Run("quota above the cpus", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/cpu.max": "800000 100000\n"})
		require.Equal(t, &CPUReading{Busy: 5000000, CPUs: 4}, s.CPU)
	})
	t.Run("no diskstats keeps io pressure", func(t *testing.T) {
		s := read(t, nil, "proc/diskstats")
		require.Nil(t, s.IOTicks)
		require.Equal(t, uint64(100), s.Pressure["io"])
		require.NotContains(t, s.Errs, "io")
	})
	t.Run("no diskstats and no io pressure", func(t *testing.T) {
		s := read(t, nil, "proc/diskstats", "sys/fs/cgroup/io.pressure")
		require.Nil(t, s.IOTicks)
		require.True(t, strings.HasPrefix(s.Errs["io"], "read /proc/diskstats: "), s.Errs["io"])
	})
	t.Run("memory max", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/memory.max": "max\n"})
		require.Equal(t, &MemReading{Used: 488636416, Total: 8589934592}, s.Mem)
	})
	t.Run("memory limit above MemTotal", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/memory.max": "17179869184\n"})
		require.Equal(t, &MemReading{Used: 488636416, Total: 8589934592}, s.Mem)
	})
	t.Run("inactive_file above current", func(t *testing.T) {
		s := read(t, map[string]string{"sys/fs/cgroup/memory.stat": "inactive_file 999999999999\n"})
		require.Equal(t, uint64(0), s.Mem.Used)
	})
	t.Run("memory.current unreadable", func(t *testing.T) {
		s := read(t, nil, "sys/fs/cgroup/memory.current")
		require.Nil(t, s.Mem)
		require.True(t, strings.HasPrefix(s.Errs["memory"], "read /sys/fs/cgroup/memory.current: "), s.Errs["memory"])
	})
}

func TestReadCgroupV1(t *testing.T) {
	s := Read(Detect(fixture(t, "cgroup1"), true), readAt)
	require.Equal(t, &CPUReading{Busy: 7000000, CPUs: 1.5, Limited: true}, s.CPU)
	require.Equal(t, &MemReading{Used: 800000000, Total: 1073741824, Limited: true}, s.Mem)
	require.NotNil(t, s.OOMKills)
	require.Equal(t, uint64(1), *s.OOMKills)
	require.Empty(t, s.Pressure)
	require.Empty(t, s.Errs)

	root := copyTree(t, "cgroup1")
	writeFiles(t, root, map[string]string{
		"sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us": "-1\n",
		"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n",
	})
	s = Read(Detect(root, true), readAt)
	require.Equal(t, &CPUReading{Busy: 7000000, CPUs: 4}, s.CPU)
	require.Equal(t, &MemReading{Used: 800000000, Total: 8589934592}, s.Mem)
}

func TestReadMissingSources(t *testing.T) {
	root := t.TempDir()
	s := Read(Detect(root, false), readAt)
	require.Nil(t, s.CPU)
	require.Nil(t, s.Mem)
	require.Nil(t, s.OOMKills)
	require.Nil(t, s.IOTicks)
	require.Len(t, s.Errs, 3)
	for kind, path := range map[string]string{"cpu": "/proc/stat", "memory": "/proc/meminfo", "io": "/proc/diskstats"} {
		require.True(t, strings.HasPrefix(s.Errs[kind], "read "+path+": "), s.Errs[kind])
		require.Contains(t, s.Errs[kind], "no such file or directory")
		require.NotContains(t, s.Errs[kind], root, "the root is not repeated")
	}
}

func TestInventory(t *testing.T) {
	item := func(kind, desc string) agentproto.InventoryItem {
		return agentproto.InventoryItem{Kind: kind, Identity: kind, Display: kind, State: "measured", Description: desc}
	}
	m := Detect(fixture(t, "host"), false)
	s := Read(m, readAt)
	require.Equal(t, []agentproto.InventoryItem{item("cpu", "host"), item("memory", "host"), item("io", "host")}, Inventory(s, m))

	m2 := Detect(fixture(t, "cgroup2"), true)
	s2 := Read(m2, readAt)
	require.Equal(t, []agentproto.InventoryItem{
		item("cpu", "container (cgroup v2)"), item("memory", "container (cgroup v2)"), item("io", "container (cgroup v2)"),
	}, Inventory(s2, m2))

	m1 := Detect(fixture(t, "cgroup1"), true)
	require.Equal(t, "container (cgroup v1)", Inventory(Read(m1, readAt), m1)[0].Description)

	noDisks := s
	noDisks.IOTicks = map[string]uint64{}
	noDisks.Pressure = map[string]uint64{}
	require.Equal(t, []agentproto.InventoryItem{item("cpu", "host"), item("memory", "host")}, Inventory(noDisks, m))

	// Host mode: io pressure alone does not inventory io.
	hostPSI := s
	hostPSI.IOTicks = map[string]uint64{}
	require.Len(t, Inventory(hostPSI, m), 2)

	pressureOnly := s2
	pressureOnly.IOTicks = nil
	require.Equal(t, "io", Inventory(pressureOnly, m2)[2].Kind)

	noCPU := s
	noCPU.CPU = nil
	noCPU.Errs = map[string]string{"cpu": "read /proc/stat: permission denied"}
	require.Equal(t, []agentproto.InventoryItem{item("memory", "host"), item("io", "host")}, Inventory(noCPU, m))
}
