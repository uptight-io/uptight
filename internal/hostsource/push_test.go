package hostsource

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParsePushNative(t *testing.T) {
	body := `{"hosts":[
		{"host":"db-01","cpu_pct":42.5,"memory_pct":71,"io_pct":3,"io_device":"nvme0n1",
		 "disks":[{"mount":"/","used_pct":64,"inodes_used_pct":3,"size_bytes":100}]},
		{"host":"db-02","at":"2026-11-24T11:59:00Z","memory_pct":10},
		{"host":"db-03","at":"2027-01-01T00:00:00Z","cpu_pct":1}]}`
	ss, err := ParsePush([]byte(body), t0, nil)
	require.NoError(t, err)
	require.Len(t, ss, 3)
	require.Equal(t, "db-01", ss[0].Host)
	require.Equal(t, t0, ss[0].At, "no time: now")
	require.Equal(t, 42.5, *ss[0].CPU)
	require.Equal(t, "nvme0n1", ss[0].IODevice)
	require.Equal(t, []Disk{{Mount: "/", UsedPct: 64, InodesUsedPct: new(3.0), SizeBytes: 100}}, ss[0].Disks)
	require.Equal(t, t0.Add(-time.Minute), ss[1].At)
	require.Nil(t, ss[1].CPU)
	require.Equal(t, t0, ss[2].At, "a future time is clamped to now")
}

func TestParsePushErrors(t *testing.T) {
	for body, want := range map[string]string{
		`{`:            "malformed JSON",
		`{}`:           "no hosts",
		`{"hosts":[]}`: "no hosts",
		`{"hosts":[{"host":"a"}],"metrics":[{}]}`:                  "not both",
		`{"metrics":[{"name":"cpu","fields":{"usage_idle":"x"}}]}`: "malformed metric",
		`{"metrics":[{"name":"cpu","fields":{"usage_idle":5}}]}`:   "no usable metrics",
	} {
		_, err := ParsePush([]byte(body), t0, nil)
		require.ErrorContains(t, err, want, body)
	}
	var b strings.Builder
	b.WriteString(`{"hosts":[`)
	for i := range MaxPushHosts + 1 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"host":"h%d","cpu_pct":1}`, i)
	}
	b.WriteString(`]}`)
	_, err := ParsePush([]byte(b.String()), t0, nil)
	require.ErrorContains(t, err, "at most 2000 hosts")
}

func TestParsePushTelegraf(t *testing.T) {
	ts := t0.Unix()
	body := func(ioTime float64, at int64) string {
		return fmt.Sprintf(`{"metrics":[
		{"name":"cpu","tags":{"cpu":"cpu-total","host":"web1"},"fields":{"usage_idle":12.5},"timestamp":%[2]d},
		{"name":"cpu","tags":{"cpu":"cpu0","host":"web1"},"fields":{"usage_idle":0},"timestamp":%[2]d},
		{"name":"mem","tags":{"host":"web1"},"fields":{"used_percent":55,"used":2147483648,"total":4294967296},"timestamp":%[2]d},
		{"name":"disk","tags":{"host":"web1","path":"/","fstype":"ext4","device":"sda1"},"fields":{"used_percent":80,"total":100,"used":80,"free":20,"inodes_used":5,"inodes_total":100},"timestamp":%[2]d},
		{"name":"disk","tags":{"host":"web1","path":"/run","fstype":"tmpfs"},"fields":{"used_percent":1},"timestamp":%[2]d},
		{"name":"diskio","tags":{"host":"web1","name":"sda"},"fields":{"io_time":%[1]g},"timestamp":%[2]d},
		{"name":"diskio","tags":{"host":"web1","name":"sdb"},"fields":{"io_time":%[1]g},"timestamp":%[2]d},
		{"name":"net","tags":{"host":"web1"},"fields":{"bytes_recv":1},"timestamp":%[2]d},
		{"name":"mem","fields":{"used_percent":1}}]}`, ioTime, at)
	}
	var c IOCounters
	ss, err := ParsePush([]byte(body(1000, ts-60)), t0, &c)
	require.NoError(t, err)
	require.Len(t, ss, 1)
	s := ss[0]
	require.Equal(t, "web1", s.Host)
	require.Equal(t, t0.Add(-time.Minute), s.At)
	require.InDelta(t, 87.5, *s.CPU, 1e-9, "100 - cpu-total usage_idle; per-cpu ignored")
	require.Equal(t, 55.0, *s.Memory)
	require.Equal(t, uint64(2<<30), s.MemoryUsedBytes)
	require.Nil(t, s.IO, "the first io_time counter has nothing to compare with")
	require.Len(t, s.Disks, 1, "tmpfs is skipped")
	require.Equal(t, Disk{Mount: "/", UsedPct: 80, InodesUsedPct: new(5.0), FSType: "ext4", Device: "sda1",
		SizeBytes: 100, UsedBytes: 80, AvailBytes: 20}, s.Disks[0])

	// 30 s of I/O in 60 s: 50% busy.
	ss, err = ParsePush([]byte(body(31000, ts)), t0, &c)
	require.NoError(t, err)
	require.InDelta(t, 50, *ss[0].IO, 1e-9)
	require.Equal(t, "sda", ss[0].IODevice, "the first of equally busy devices")

	// A counter reset (reboot) gives no reading.
	ss, err = ParsePush([]byte(body(10, ts+60)), t0.Add(time.Minute), &c)
	require.NoError(t, err)
	require.Nil(t, ss[0].IO)
}

func TestTelegrafTime(t *testing.T) {
	now := t0
	sec := t0.Add(-time.Hour)
	require.Equal(t, sec, telegrafTime(float64(sec.Unix()), now))
	require.Equal(t, sec, telegrafTime(float64(sec.UnixMilli()), now))
	require.Equal(t, sec, telegrafTime(float64(sec.UnixMicro()), now))
	require.Equal(t, sec.Unix(), telegrafTime(float64(sec.UnixNano()), now).Unix())
	require.Equal(t, now, telegrafTime(0, now))
	require.Equal(t, now, telegrafTime(float64(t0.Add(time.Hour).Unix()), now), "future clamps to now")
}

func TestTrimHostList(t *testing.T) {
	require.Equal(t, "a, b", TrimHostList([]string{"a", "b"}, 3))
	require.Equal(t, "a, b +2 more", TrimHostList([]string{"a", "b", "c", "d"}, 2))
}
