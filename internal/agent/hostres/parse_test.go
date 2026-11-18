package hostres

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fixture is the absolute path of a testdata tree.
func fixture(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	require.NoError(t, err)
	return p
}

// tree writes files (path relative to the root -> content) into a new
// temporary root. A path ending in "/" makes an empty directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, files)
	return root
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, p)
		if strings.HasSuffix(p, "/") {
			require.NoError(t, os.MkdirAll(full, 0o755))
			continue
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
}

// copyTree copies a testdata tree into a new temporary root.
func copyTree(t *testing.T, name string) string {
	t.Helper()
	src := fixture(t, name)
	root := t.TempDir()
	require.NoError(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(root, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	}))
	return root
}

func readFixture(t *testing.T, tree, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixture(t, tree), rel))
	require.NoError(t, err)
	return b
}

func TestParseProcStat(t *testing.T) {
	stat := readFixture(t, "host", "proc/stat")
	busy, total, cpus, err := ParseProcStat(bytes.NewReader(stat))
	require.NoError(t, err)
	require.Equal(t, uint64(1500), busy)
	require.Equal(t, uint64(10000), total)
	require.Equal(t, 4, cpus)

	// A large server's intr line (one counter per IRQ) is longer than
	// bufio's default 64 KiB token limit.
	var cpuLines []string
	for _, l := range strings.Split(string(stat), "\n") {
		if strings.HasPrefix(l, "cpu") {
			cpuLines = append(cpuLines, l)
		}
	}
	long := strings.Join(cpuLines, "\n") + "\nintr " + strings.Repeat("1 ", 150<<10) + "\nctxt 1\n"
	require.Greater(t, len(long), 300<<10)
	busy, total, cpus, err = ParseProcStat(strings.NewReader(long))
	require.NoError(t, err)
	require.Equal(t, uint64(1500), busy)
	require.Equal(t, uint64(10000), total)
	require.Equal(t, 4, cpus)

	_, _, _, err = ParseProcStat(strings.NewReader("intr 1\n"))
	require.Error(t, err)
	_, _, _, err = ParseProcStat(strings.NewReader("cpu  1 2 3\n"))
	require.Error(t, err)
	_, _, _, err = ParseProcStat(strings.NewReader("cpu  1 2 3 4 5 6 x 8\n"))
	require.Error(t, err)
}

func TestParseMeminfo(t *testing.T) {
	total, avail, err := ParseMeminfo(bytes.NewReader(readFixture(t, "host", "proc/meminfo")))
	require.NoError(t, err)
	require.Equal(t, uint64(8589934592), total)
	require.Equal(t, uint64(773094400), avail)

	_, _, err = ParseMeminfo(strings.NewReader("MemTotal:        8388608 kB\nMemFree:          300000 kB\n"))
	require.EqualError(t, err, "MemAvailable missing")
	_, _, err = ParseMeminfo(strings.NewReader("MemAvailable:     754975 kB\n"))
	require.EqualError(t, err, "MemTotal missing")
}

func TestParseKeyValue(t *testing.T) {
	vmstat := readFixture(t, "host", "proc/vmstat")
	v, ok := ParseKeyValue(bytes.NewReader(vmstat), "oom_kill")
	require.True(t, ok)
	require.Equal(t, uint64(3), v)

	events := readFixture(t, "cgroup2", "sys/fs/cgroup/memory.events")
	v, ok = ParseKeyValue(bytes.NewReader(events), "oom_kill")
	require.True(t, ok)
	require.Equal(t, uint64(2), v)
	v, ok = ParseKeyValue(bytes.NewReader(events), "oom")
	require.True(t, ok)
	require.Equal(t, uint64(5), v)

	v, ok = ParseKeyValue(bytes.NewReader(vmstat), "nope")
	require.False(t, ok)
	require.Zero(t, v)
}

func diskLine(name string, ticks int) string {
	return fmt.Sprintf(" 8 0 %s 1 0 2 0 0 0 0 0 0 %d 0 0 0 0 0\n", name, ticks)
}

func TestParseDiskstats(t *testing.T) {
	got := ParseDiskstats(bytes.NewReader(readFixture(t, "host", "proc/diskstats")))
	require.Equal(t, map[string]uint64{"sda": 1000, "nvme0n1": 200, "dm-0": 800}, got)

	cases := []struct {
		names []string
		want  []string
	}{
		{[]string{"md127", "md127p1"}, []string{"md127"}},
		{[]string{"mmcblk0", "mmcblk0p1"}, []string{"mmcblk0"}},
		{[]string{"sdb1"}, []string{"sdb1"}},
		{[]string{"dm-1", "dm-10"}, []string{"dm-1", "dm-10"}},
		{[]string{"md1", "md12"}, []string{"md1", "md12"}},
		{[]string{"nvme0n1", "nvme0n10"}, []string{"nvme0n1", "nvme0n10"}},
		{[]string{"nbd1", "nbd10"}, []string{"nbd1", "nbd10"}},
		{[]string{"rbd1", "rbd10"}, []string{"rbd1", "rbd10"}},
		{[]string{"sda", "sda1", "sda12"}, []string{"sda"}},
		{[]string{"nvme0n1", "nvme0n1p1"}, []string{"nvme0n1"}},
		{[]string{"xvda", "xvda2", "vdb", "vdb3"}, []string{"vdb", "xvda"}},
		{[]string{"loop0", "ram1", "zram0", "sr0", "fd0"}, nil},
	}
	for _, c := range cases {
		var in strings.Builder
		for i, n := range c.names {
			in.WriteString(diskLine(n, 50-i))
		}
		got := ParseDiskstats(strings.NewReader(in.String()))
		require.NotNil(t, got, "%v", c.names)
		var names []string
		for n := range got {
			names = append(names, n)
		}
		sort.Strings(names)
		require.Equal(t, c.want, names, "%v", c.names)
	}

	// Short lines are skipped.
	got = ParseDiskstats(strings.NewReader(" 8 0 sda 1 2 3\n" + diskLine("sdb", 7)))
	require.Equal(t, map[string]uint64{"sdb": 7}, got)

	// The names never alias the input buffer.
	buf := []byte(diskLine("sda", 10) + diskLine("vdb", 20))
	got = ParseDiskstats(bytes.NewReader(buf))
	for i := range buf {
		buf[i] = 'x'
	}
	require.Equal(t, map[string]uint64{"sda": 10, "vdb": 20}, got)
}

func TestParseDiskstatsCap(t *testing.T) {
	var in strings.Builder
	var names []string
	for i := 0; i < 300; i++ {
		n := "vd" + string(rune('a'+i/(26*26))) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
		names = append(names, n)
	}
	// Written in reverse so the cap is by name, not by input order.
	for i := len(names) - 1; i >= 0; i-- {
		in.WriteString(diskLine(names[i], i))
	}
	got := ParseDiskstats(strings.NewReader(in.String()))
	require.Len(t, got, MaxDevices)
	for _, n := range names[:MaxDevices] {
		require.Contains(t, got, n)
	}
}

func TestParsePressureSomeTotal(t *testing.T) {
	v, err := ParsePressureSomeTotal(bytes.NewReader(readFixture(t, "host", "proc/pressure/memory")))
	require.NoError(t, err)
	require.Equal(t, uint64(2000000), v)
	_, err = ParsePressureSomeTotal(strings.NewReader("full avg10=0 total=5\n"))
	require.Error(t, err)
	_, err = ParsePressureSomeTotal(strings.NewReader("some avg10=0 avg60=0\n"))
	require.Error(t, err)
}

func TestParseCPUMax(t *testing.T) {
	cases := []struct {
		in      string
		cpus    float64
		limited bool
	}{
		{"max 100000", 0, false},
		{"max 100000\n", 0, false},
		{"200000 100000", 2, true},
		{"200000 100000\n", 2, true},
		{"150000 100000", 1.5, true},
		{"x", 0, false},
		{"0 100000", 0, false},
		{"100000 0", 0, false},
	}
	for _, c := range cases {
		cpus, limited := ParseCPUMax(c.in)
		require.Equal(t, c.cpus, cpus, c.in)
		require.Equal(t, c.limited, limited, c.in)
	}
}

func TestParseArcstats(t *testing.T) {
	arc := readFixture(t, "zfs", "proc/spl/kstat/zfs/arcstats")
	size, cMin, ok := ParseArcstats(bytes.NewReader(arc))
	require.True(t, ok)
	require.Equal(t, uint64(4096000000), size)
	require.Equal(t, uint64(512000000), cMin)

	without := strings.ReplaceAll(string(arc), "c_min                           4    512000000\n", "")
	_, _, ok = ParseArcstats(strings.NewReader(without))
	require.False(t, ok)
}

func TestParseCPUList(t *testing.T) {
	cases := map[string]int{"0-3": 4, "0-3\n": 4, "0-3,8": 5, "0,2,4": 3, "": 0, "a-b": 0, "3-1": 0}
	for in, want := range cases {
		require.Equal(t, want, ParseCPUList(in), in)
	}
}
