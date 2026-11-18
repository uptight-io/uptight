package hostres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

var t0 = time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)

const gib8 = uint64(8 << 30)

// win stamps At = t0 + i*step on each sample.
func win(step time.Duration, ss ...Sample) []Sample {
	for i := range ss {
		ss[i].At = t0.Add(time.Duration(i) * step)
	}
	return ss
}

func def(k string) agentproto.HostSpec { return agentproto.DefaultHostSpec(k) }

var (
	mHost = Mode{Kind: ModeHost}
	mV2   = Mode{Kind: ModeCgroup2}
	mV1   = Mode{Kind: ModeCgroup1}
)

func cpuS(busy, total uint64, cpus float64) Sample {
	return Sample{CPU: &CPUReading{Busy: busy, Total: total, CPUs: cpus}}
}

func cgCPU(busy uint64, cpus float64, limited bool) Sample {
	return Sample{CPU: &CPUReading{Busy: busy, CPUs: cpus, Limited: limited}}
}

func memS(used, total uint64) Sample {
	return Sample{Mem: &MemReading{Used: used, Total: total}}
}

func memOOM(used uint64, oom uint64) Sample {
	s := memS(used, gib8)
	s.OOMKills = new(oom)
	return s
}

func ioS(ticks map[string]uint64) Sample { return Sample{IOTicks: ticks} }

func withP(s Sample, kind string, total uint64) Sample {
	s.Pressure = map[string]uint64{kind: total}
	return s
}

func pct(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

type evalRow struct {
	name   string
	kind   string
	win    []Sample
	spec   *agentproto.HostSpec
	mode   *Mode
	status check.Status
	msg    string // exact, unless prefix or suffix is set
	prefix string
	suffix string
	also   func(t *testing.T, h *check.HostInfo, msg string)
}

func runRows(t *testing.T, rows []evalRow) {
	t.Helper()
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			sp := def(r.kind)
			if r.spec != nil {
				sp = *r.spec
			}
			m := mHost
			if r.mode != nil {
				m = *r.mode
			}
			res := Evaluate(r.kind, r.win, sp, m)
			require.Equal(t, r.status, res.Status, res.Message)
			switch {
			case r.prefix != "":
				require.True(t, strings.HasPrefix(res.Message, r.prefix), res.Message)
			case r.suffix != "":
				require.True(t, strings.HasSuffix(res.Message, r.suffix), res.Message)
			case r.msg != "":
				require.Equal(t, r.msg, res.Message)
			}
			require.NotNil(t, res.Host)
			require.Equal(t, r.kind, res.Host.Kind)
			require.Equal(t, m.Kind, res.Host.Source)
			require.Equal(t, sp.WindowS, res.Host.WindowS)
			require.True(t, res.At.IsZero())
			require.Zero(t, res.Latency)
			if r.also != nil {
				r.also(t, res.Host, res.Message)
			}
		})
	}
}

func TestEvaluateCPU(t *testing.T) {
	runRows(t, []evalRow{
		{name: "host", kind: "cpu", win: win(5*time.Minute, cpuS(1000, 10000, 4), cpuS(10300, 20000, 4)),
			status: check.StatusWarning, msg: "cpu 93% busy (5m avg, 4 CPUs)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Equal(t, 93, pct(h.Pct))
				require.Equal(t, 300, h.CoveredS)
				require.False(t, h.WarmingUp)
				require.Equal(t, 4.0, h.CPUs)
				require.False(t, h.Limited)
				require.Equal(t, "host", h.Source)
			}},
		{name: "crit", kind: "cpu", win: win(5*time.Minute, cpuS(1000, 10000, 4), cpuS(10800, 20000, 4)),
			status: check.StatusDown, msg: "cpu 98% busy (5m avg, 4 CPUs)"},
		{name: "boundary", kind: "cpu", win: win(5*time.Minute, cpuS(0, 0, 4), cpuS(8950, 10000, 4)),
			status: check.StatusWarning, msg: "cpu 90% busy (5m avg, 4 CPUs)"},
		{name: "one CPU", kind: "cpu", win: win(5*time.Minute, cpuS(1000, 10000, 1), cpuS(10300, 20000, 1)),
			status: check.StatusWarning, msg: "cpu 93% busy (5m avg, 1 CPU)"},
		{name: "idle", kind: "cpu", win: win(5*time.Minute, cpuS(1000, 10000, 4), cpuS(1000, 10000, 4)),
			status: check.StatusUp, msg: "cpu 0% busy (5m avg, 4 CPUs)"},
		{name: "cgroup limited", kind: "cpu", mode: &mV2, win: win(5*time.Minute, cgCPU(0, 2, true), cgCPU(558000000, 2, true)),
			status: check.StatusWarning, msg: "cpu 93% busy (5m avg, of container limit 2 CPUs)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.True(t, h.Limited)
				require.Equal(t, 2.0, h.CPUs)
			}},
		{name: "cgroup unlimited", kind: "cpu", mode: &mV2, win: win(5*time.Minute, cgCPU(0, 4, false), cgCPU(600000000, 4, false)),
			status: check.StatusUp, msg: "cpu 50% busy (5m avg, 4 CPUs)"},
		{name: "fractional quota", kind: "cpu", mode: &mV1, win: win(5*time.Minute, cgCPU(0, 1.5, true), cgCPU(225000000, 1.5, true)),
			status: check.StatusUp, msg: "cpu 50% busy (5m avg, of container limit 1.5 CPUs)"},
		{name: "burst", kind: "cpu", mode: &mV2, win: win(5*time.Minute, cgCPU(0, 2, true), cgCPU(720000000, 2, true)),
			status: check.StatusDown, msg: "cpu 100% busy (5m avg, of container limit 2 CPUs)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 100, pct(h.Pct)) }},
	})
}

func TestEvaluateMemory(t *testing.T) {
	custom := agentproto.HostSpec{WarnPct: 85, CritPct: 92, WindowS: 300, PressureWarnPct: 40}
	limited := Sample{Mem: &MemReading{Used: 488636416, Total: 536870912, Limited: true}}
	runRows(t, []evalRow{
		{name: "host", kind: "memory", win: win(150*time.Second, memS(7816840192, gib8), memS(7816840192, gib8), memS(7816840192, gib8)),
			status: check.StatusWarning, msg: "memory 91% used (7.3 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Equal(t, uint64(7816840192), h.UsedBytes)
				require.Equal(t, gib8, h.TotalBytes)
				require.Equal(t, 91, pct(h.Pct))
				require.Nil(t, h.OOMKills)
			}},
		{name: "container", kind: "memory", mode: &mV2, win: win(150*time.Second, limited, limited, limited),
			status: check.StatusWarning, msg: "memory 91% used (466.0 of 512.0 MiB limit, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.True(t, h.Limited) }},
		{name: "mean", kind: "memory", win: win(150*time.Second, memS(gib8*4/10, gib8), memS(gib8*6/10, gib8), memS(gib8*8/10, gib8)),
			status: check.StatusUp, msg: "memory 60% used (4.8 of 8.0 GiB, 5m avg)"},
		{name: "custom warning", kind: "memory", spec: &custom, win: win(300*time.Second, memS(7816840192, gib8), memS(7816840192, gib8)),
			status: check.StatusWarning},
		{name: "custom down", kind: "memory", spec: &custom, win: win(300*time.Second, memS(7902739825, gib8), memS(7902739825, gib8)),
			status: check.StatusDown, msg: "memory 92% used (7.4 of 8.0 GiB, 5m avg)"},
	})
}

func TestEvaluateOOMWindow(t *testing.T) {
	half := gib8 / 2
	contHost := Mode{Kind: ModeHost, HostsContainers: true}
	runRows(t, []evalRow{
		{name: "two kills", kind: "memory", win: win(150*time.Second, memOOM(half, 3), memOOM(half, 3), memOOM(half, 5)),
			status: check.StatusWarning, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg); OOM killer ran 2 times since 14:00:00 UTC",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 2, pct(h.OOMKills)) }},
		{name: "one kill", kind: "memory", win: win(150*time.Second, memOOM(half, 3), memOOM(half, 3), memOOM(half, 4)),
			status: check.StatusWarning, suffix: "; OOM killer ran 1 time since 14:00:00 UTC"},
		{name: "container host", kind: "memory", mode: &contHost, win: win(150*time.Second, memOOM(half, 3), memOOM(half, 3), memOOM(half, 4)),
			status: check.StatusWarning, suffix: "; OOM killer ran 1 time since 14:00:00 UTC (including inside containers)"},
		{name: "no counter", kind: "memory", win: win(150*time.Second, memS(half, gib8), memS(half, gib8), memS(half, gib8)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Nil(t, h.OOMKills) }},
		{name: "old kill out of window", kind: "memory",
			win:    win(150*time.Second, memOOM(half, 3), memOOM(half, 4), memOOM(half, 4), memOOM(half, 4), memOOM(half, 4)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 0, pct(h.OOMKills)) }},
		{name: "kill over memory down", kind: "memory", win: win(300*time.Second, memOOM(gib8, 3), memOOM(gib8, 4)),
			status: check.StatusDown, prefix: "memory 100% used"},
	})
}

func TestEvaluateIO(t *testing.T) {
	runRows(t, []evalRow{
		{name: "host", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 1000, "nvme0n1": 200}), ioS(map[string]uint64{"sda": 289000, "nvme0n1": 30200})),
			status: check.StatusDown, msg: "disk sda 96% busy (5m avg)", // at or over the default crit_pct 95
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Equal(t, "sda", h.Device)
				require.False(t, h.HostDevice)
				require.Equal(t, 96, pct(h.Pct))
			}},
		{name: "crit", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 0}), ioS(map[string]uint64{"sda": 297000})),
			status: check.StatusDown, msg: "disk sda 99% busy (5m avg)"},
		{name: "tie", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 0, "nvme0n1": 0}), ioS(map[string]uint64{"sda": 150000, "nvme0n1": 150000})),
			status: check.StatusUp, msg: "disk nvme0n1 50% busy (5m avg)"},
		{name: "device removed", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 1000, "nvme0n1": 200}), ioS(map[string]uint64{"nvme0n1": 30200})),
			status: check.StatusUp, msg: "disk nvme0n1 10% busy (5m avg)"},
		{name: "counter down", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 5000, "nvme0n1": 0}), ioS(map[string]uint64{"sda": 10, "nvme0n1": 30000})),
			status: check.StatusUp, msg: "disk nvme0n1 10% busy (5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.False(t, h.WarmingUp)
				require.Equal(t, 300, h.CoveredS)
			}},
		{name: "dip mid-window", kind: "io", win: win(150*time.Second,
			ioS(map[string]uint64{"sda": 5000, "nvme0n1": 0}), ioS(map[string]uint64{"sda": 10, "nvme0n1": 15000}), ioS(map[string]uint64{"sda": 289000, "nvme0n1": 30000})),
			status: check.StatusUp, msg: "disk nvme0n1 10% busy (5m avg)"},
		{name: "faster than wall clock is clamped", kind: "io", win: win(5*time.Minute, ioS(map[string]uint64{"sda": 0}), ioS(map[string]uint64{"sda": 400000})),
			status: check.StatusDown, msg: "disk sda 100% busy (5m avg)"},
	})
}

func TestEvaluateIOContainer(t *testing.T) {
	start := map[string]uint64{"sda": 1000, "nvme0n1": 200}
	end := map[string]uint64{"sda": 289000, "nvme0n1": 30200}
	notVisible := func(p uint64) Sample { return withP(Sample{}, "io", p) }
	runRows(t, []evalRow{
		{name: "host disk", kind: "io", mode: &mV2, win: win(5*time.Minute, ioS(start), ioS(end)),
			status: check.StatusUp, msg: "host disk sda 96% busy (5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.True(t, h.HostDevice)
				require.Equal(t, 96, pct(h.Pct))
				require.Equal(t, "sda", h.Device)
			}},
		{name: "with pressure", kind: "io", mode: &mV2, win: win(5*time.Minute, withP(ioS(start), "io", 0), withP(ioS(end), "io", 135000000)),
			status: check.StatusWarning, msg: "host disk sda 96% busy (5m avg); io pressure: tasks stalled 45% of the last 5 minutes"},
		{name: "at crit, cgroup v1", kind: "io", mode: &mV1, win: win(5*time.Minute, ioS(map[string]uint64{"sda": 0}), ioS(map[string]uint64{"sda": 297000})),
			status: check.StatusUp, msg: "host disk sda 99% busy (5m avg)"},
		{name: "no disks", kind: "io", mode: &mV2, win: win(5*time.Minute, notVisible(0), notVisible(36000000)),
			status: check.StatusUp, msg: "io pressure: tasks stalled 12% of the last 5 minutes (host disks not visible)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Nil(t, h.Pct)
				require.Equal(t, 12, pct(h.PressurePct))
			}},
		{name: "no disks, high pressure", kind: "io", mode: &mV2, win: win(5*time.Minute, notVisible(0), notVisible(135000000)),
			status: check.StatusWarning, msg: "io pressure: tasks stalled 45% of the last 5 minutes (host disks not visible)"},
		{name: "quiet lxcfs", kind: "io", mode: &mV2, win: win(5*time.Minute, ioS(map[string]uint64{}), ioS(map[string]uint64{}), ioS(map[string]uint64{})),
			status: check.StatusUp, msg: "io: no disk activity visible",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Nil(t, h.Pct) }},
		{name: "quiet lxcfs, high pressure", kind: "io", mode: &mV2, win: win(5*time.Minute, withP(ioS(map[string]uint64{}), "io", 0), withP(ioS(map[string]uint64{}), "io", 135000000)),
			status: check.StatusWarning, msg: "io: no disk activity visible; io pressure: tasks stalled 45% of the last 5 minutes"},
		{name: "unreadable", kind: "io", mode: &mV2, win: win(5*time.Minute, ioS(start),
			Sample{Errs: map[string]string{"io": "read /proc/diskstats: no such file or directory"}}),
			status: check.StatusUnknown, msg: "io: read /proc/diskstats: no such file or directory"},
	})

	t.Run("from Read", func(t *testing.T) {
		root := copyTree(t, "cgroup2")
		require.NoError(t, os.Remove(filepath.Join(root, "proc/diskstats")))
		m := Detect(root, true)
		s1 := Read(m, t0)
		writeFiles(t, root, map[string]string{"sys/fs/cgroup/io.pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=135000100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"})
		s2 := Read(m, t0.Add(5*time.Minute))
		require.NotContains(t, s2.Errs, "io")
		res := Evaluate("io", []Sample{s1, s2}, def("io"), m)
		require.Equal(t, check.StatusWarning, res.Status)
		require.Equal(t, "io pressure: tasks stalled 45% of the last 5 minutes (host disks not visible)", res.Message)
	})
}

func TestEvaluatePressure(t *testing.T) {
	half := gib8 / 2
	off := def("memory")
	off.PressureWarnPct = 0
	oneMin := def("memory")
	oneMin.WindowS = 60
	runRows(t, []evalRow{
		{name: "warns", kind: "memory", win: win(5*time.Minute, withP(memS(half, gib8), "memory", 0), withP(memS(half, gib8), "memory", 141000000)),
			status: check.StatusWarning, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg); memory pressure: tasks stalled 47% of the last 5 minutes",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 47, pct(h.PressurePct)) }},
		{name: "never down", kind: "cpu", win: win(5*time.Minute, withP(cpuS(0, 0, 4), "cpu", 0), withP(cpuS(1000, 10000, 4), "cpu", 300000000)),
			status: check.StatusWarning, msg: "cpu 10% busy (5m avg, 4 CPUs); cpu pressure: tasks stalled 100% of the last 5 minutes"},
		{name: "disabled", kind: "memory", spec: &off, win: win(5*time.Minute, withP(memS(half, gib8), "memory", 0), withP(memS(half, gib8), "memory", 297000000)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 99, pct(h.PressurePct)) }},
		{name: "below", kind: "memory", win: win(5*time.Minute, withP(memS(half, gib8), "memory", 0), withP(memS(half, gib8), "memory", 117000000)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Equal(t, 39, pct(h.PressurePct)) }},
		{name: "absent", kind: "memory", win: win(5*time.Minute, withP(memS(half, gib8), "cpu", 0), withP(memS(half, gib8), "cpu", 300000000)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.Nil(t, h.PressurePct) }},
		{name: "counter down", kind: "memory", win: win(150*time.Second,
			withP(memS(half, gib8), "memory", 500000000), withP(memS(half, gib8), "memory", 10), withP(memS(half, gib8), "memory", 141000010)),
			status: check.StatusUp, msg: "memory 50% used (4.0 of 8.0 GiB, 5m avg)",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Nil(t, h.PressurePct)
				require.False(t, h.WarmingUp, "a pressure reset never moves the start")
			}},
		{name: "1m window", kind: "memory", spec: &oneMin, win: win(time.Minute, withP(memS(half, gib8), "memory", 0), withP(memS(half, gib8), "memory", 28200000)),
			status: check.StatusWarning, suffix: "tasks stalled 47% of the last 1 minute"},
	})
}

func TestEvaluateWarmUp(t *testing.T) {
	runRows(t, []evalRow{
		{name: "cpu", kind: "cpu", win: win(120*time.Second, cpuS(0, 0, 4), cpuS(9300, 10000, 4)),
			status: check.StatusUnknown, msg: "collecting samples: 2m of the 5m window; cpu 93% busy so far",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.True(t, h.WarmingUp)
				require.Equal(t, 120, h.CoveredS)
				require.Equal(t, 93, pct(h.Pct))
			}},
		{name: "one sample", kind: "cpu", win: win(time.Second, cpuS(0, 0, 4)),
			status: check.StatusUnknown, msg: "collecting samples: 0s of the 5m window",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Nil(t, h.Pct)
				require.True(t, h.WarmingUp)
			}},
		{name: "memory", kind: "memory", win: win(time.Second, memS(3521873183, gib8)),
			status: check.StatusUnknown, msg: "collecting samples: 0s of the 5m window; memory 41% used so far",
			also: func(t *testing.T, h *check.HostInfo, _ string) { require.True(t, h.WarmingUp) }},
		{name: "io", kind: "io", win: win(90*time.Second, ioS(map[string]uint64{"sda": 0}), ioS(map[string]uint64{"sda": 10800})),
			status: check.StatusUnknown, msg: "collecting samples: 1m30s of the 5m window; disk sda 12% busy so far"},
		{name: "io in a container", kind: "io", mode: &mV2, win: win(90*time.Second, ioS(map[string]uint64{"sda": 0}), ioS(map[string]uint64{"sda": 10800})),
			status: check.StatusUnknown, msg: "collecting samples: 1m30s of the 5m window; host disk sda 12% busy so far"},
		{name: "OOM overrides", kind: "memory", win: win(time.Minute, memOOM(8332236554, 3), memOOM(8332236554, 4)),
			status: check.StatusWarning, msg: "memory 97% used (7.8 of 8.0 GiB, 1m avg so far); OOM killer ran 1 time since 14:00:00 UTC",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.False(t, h.WarmingUp)
				require.Equal(t, 60, h.CoveredS)
				require.Equal(t, 1, pct(h.OOMKills))
			}},
	})
}

func TestEvaluateCounterReset(t *testing.T) {
	runRows(t, []evalRow{
		{name: "cpu busy", kind: "cpu", win: win(150*time.Second,
			cpuS(1000, 10000, 4), cpuS(2000, 20000, 4), cpuS(3000, 30000, 4), cpuS(10, 40000, 4), cpuS(1000, 50000, 4)),
			status: check.StatusUnknown, prefix: "collecting samples: 2m30s of the 5m window",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Equal(t, 150, h.CoveredS)
				require.True(t, h.WarmingUp)
			}},
		{name: "cpu total, host", kind: "cpu", win: win(150*time.Second,
			cpuS(1000, 10000, 4), cpuS(2000, 20000, 4), cpuS(3000, 30000, 4), cpuS(4000, 100, 4), cpuS(5000, 10000, 4)),
			status: check.StatusUnknown, prefix: "collecting samples: 2m30s of the 5m window"},
		{name: "cgroup busy", kind: "cpu", mode: &mV2, win: win(150*time.Second,
			cgCPU(1000, 2, true), cgCPU(2000, 2, true), cgCPU(3000, 2, true), cgCPU(10, 2, true), cgCPU(1000, 2, true)),
			status: check.StatusUnknown, prefix: "collecting samples: 2m30s of the 5m window"},
		{name: "memory oom counter", kind: "memory", win: win(150*time.Second,
			memOOM(gib8/2, 5), memOOM(gib8/2, 5), memOOM(gib8/2, 5), memOOM(gib8/2, 0), memOOM(gib8/2, 0)),
			status: check.StatusUnknown, prefix: "collecting samples: 2m30s of the 5m window"},
		{name: "reset before the base is irrelevant", kind: "cpu", win: win(150*time.Second,
			cpuS(9000, 10000, 4), cpuS(10, 20000, 4), cpuS(20, 30000, 4), cpuS(30, 40000, 4), cpuS(40, 50000, 4)),
			status: check.StatusUp, msg: "cpu 0% busy (5m avg, 4 CPUs)"},
	})
}

func TestEvaluateErrors(t *testing.T) {
	runRows(t, []evalRow{
		{name: "read error", kind: "cpu", win: win(5*time.Minute, cpuS(0, 0, 4),
			Sample{Errs: map[string]string{"cpu": "read /proc/stat: permission denied"}}),
			status: check.StatusUnknown, msg: "cpu: read /proc/stat: permission denied",
			also: func(t *testing.T, h *check.HostInfo, _ string) {
				require.Nil(t, h.Pct)
				require.False(t, h.WarmingUp)
			}},
		{name: "no samples", kind: "memory", win: nil, status: check.StatusUnknown, msg: "no samples yet"},
	})
}

func TestEvaluateLongWindowTexts(t *testing.T) {
	require.Equal(t, "5m", shortDur(5*time.Minute))
	require.Equal(t, "30m", shortDur(30*time.Minute))
	require.Equal(t, "1m30s", shortDur(90*time.Second))
	require.Equal(t, "0s", shortDur(400*time.Millisecond))
	require.Equal(t, "5 minutes", longDur(5*time.Minute))
	require.Equal(t, "1 minute", longDur(time.Minute))
	require.Equal(t, "1m30s", longDur(90*time.Second))
	require.Equal(t, "4 CPUs", cpusText(4))
	require.Equal(t, "1 CPU", cpusText(1))
	require.Equal(t, "1.5 CPUs", cpusText(1.5))
	require.Equal(t, "0.33 CPUs", cpusText(1.0/3))
}
