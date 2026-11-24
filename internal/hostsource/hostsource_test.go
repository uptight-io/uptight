package hostsource

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func TestHostName(t *testing.T) {
	for raw, want := range map[string]string{
		"db-01":              "db-01",
		"DB-01.Example.com":  "db-01.example.com",
		"10.0.0.5:9100":      "10.0.0.5",
		"[2001:db8::1]:9100": "2001-db8-1",
		"web 1":              "web-1",
		"host.example.com.":  "host.example.com",
		"  spaced  ":         "spaced",
		"x":                  "x",
		"a_very_long_host_name_that_keeps_going_and_going_past_the_limit": "a_very_long_host_name_that_keeps_going_and_going_past_the_limit"[:63],
	} {
		got, ok := HostName(raw)
		require.True(t, ok, raw)
		require.Equal(t, want, got, raw)
	}
	for _, raw := range []string{"", "   ", "???", ":9100", "..."} {
		_, ok := HostName(raw)
		require.False(t, ok, raw)
	}
}

func TestProblems(t *testing.T) {
	require.Empty(t, Problems(Sample{Host: "a", CPU: new(50.0), Disks: []Disk{{Mount: "/", UsedPct: 10}}}))

	p := Problems(Sample{Host: "", CPU: new(101.0), Memory: new(-1.0),
		Disks: []Disk{{Mount: "var", UsedPct: 5}, {Mount: "/", UsedPct: 200}, {Mount: "/", UsedPct: 1, InodesUsedPct: new(-3.0)}}})
	require.Len(t, p, 7)
	require.Contains(t, p[0], "not a usable host name")
	require.Contains(t, p, "cpu must be a percentage between 0 and 100")
	require.Contains(t, p, "memory must be a percentage between 0 and 100")
	require.Contains(t, p, "disks[0]: mount must be an absolute path")
	require.Contains(t, p, "disks[1]: used_pct must be a percentage between 0 and 100")
	require.Contains(t, p, "disks[2]: mount / listed twice")
	require.Contains(t, p, "disks[2]: inodes_used_pct must be a percentage between 0 and 100")
}

func TestEvaluate(t *testing.T) {
	src := config.Source{Name: "telegraf", Type: config.SourcePush, Env: "prod",
		CPU: &config.HostPatch{WarnPct: new(70), CritPct: new(80)}}
	d := config.Discovery{Disk: &config.DiskPatch{WarnPct: new(60)}}
	ms := Evaluate(src, d, Sample{Host: "DB-01:9100", At: t0, CPU: new(85.4), Memory: new(91.0), IO: new(12.0),
		MemoryUsedBytes: 3 << 30, MemoryTotalBytes: 4 << 30, IODevice: "sda",
		Disks: []Disk{{Mount: "/var", UsedPct: 62, InodesUsedPct: new(96.0)}, {Mount: "/", UsedPct: 10, SizeBytes: 10 << 30, UsedBytes: 1 << 30, AvailBytes: 9 << 30}}})
	require.Len(t, ms, 5)

	names := []string{}
	for _, m := range ms {
		names = append(names, m.Check)
		require.Equal(t, "db-01", m.Host)
		require.Equal(t, t0, m.Result.At)
	}
	require.Equal(t, []string{"db-01:cpu", "db-01:memory", "db-01:io", "db-01:disk:root", "db-01:disk:var"}, names)

	cpu := ms[0].Result
	require.Equal(t, check.StatusDown, cpu.Status, "85 >= the source's crit 80")
	require.Equal(t, 85, *cpu.Host.Pct)
	require.Equal(t, "source telegraf", cpu.Host.Source)
	require.Equal(t, "cpu 85% busy, from telegraf", cpu.Message)

	mem := ms[1].Result
	require.Equal(t, check.StatusWarning, mem.Status, "built-in memory thresholds 90/95")
	require.Equal(t, "memory 91% used (3.0 of 4.0 GiB), from telegraf", mem.Message)

	require.Equal(t, check.StatusUp, ms[2].Result.Status)
	require.Equal(t, "io 12% busy (sda), from telegraf", ms[2].Result.Message)

	root := ms[3].Result
	require.Equal(t, check.StatusUp, root.Status)
	require.Equal(t, "/ 10% used (1.0 of 10.0 GiB, 9.0 GiB free), from telegraf", root.Message)
	require.Equal(t, "/", ms[3].Target)

	v := ms[4].Result
	require.Equal(t, check.StatusDown, v.Status, "inodes 96% beat the 62% warning (discovery warn 60)")
	require.Equal(t, "/var 62% used, inodes 96% used, from telegraf", v.Message)
	require.Equal(t, 96, *v.Disk.InodesUsedPct)
}

func TestEvaluateSizeUnits(t *testing.T) {
	src := config.Source{Name: "s"}
	ms := Evaluate(src, config.Discovery{}, Sample{Host: "h", At: t0, Memory: new(50.0), MemoryUsedBytes: 256 << 20, MemoryTotalBytes: 512 << 20,
		Disks: []Disk{{Mount: "/big", UsedPct: 50, SizeBytes: 4 << 40, UsedBytes: 2 << 40, AvailBytes: 2 << 40},
			{Mount: "/tiny", UsedPct: 50, SizeBytes: 8, UsedBytes: 4, AvailBytes: 4}}})
	require.Equal(t, "memory 50% used (256.0 of 512.0 MiB), from s", ms[0].Result.Message)
	require.Equal(t, "/big 50% used (2.0 of 4.0 TiB, 2.0 TiB free), from s", ms[1].Result.Message)
	require.Equal(t, "/tiny 50% used, from s", ms[2].Result.Message, "a size under 1 MiB is not shown")
}

func TestEvaluateSkipsUnreported(t *testing.T) {
	ms := Evaluate(config.Source{Name: "s"}, config.Discovery{}, Sample{Host: "h", At: t0, Memory: new(5.0)})
	require.Len(t, ms, 1)
	require.Equal(t, "h:memory", ms[0].Check)
}

func TestStale(t *testing.T) {
	r := Stale(config.Source{Name: "prom"}, t0, t0.Add(10*time.Minute))
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "no data from source prom since 2026-11-24T12:00:00Z", r.Message)
}
