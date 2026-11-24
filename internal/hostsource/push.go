package hostsource

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// A push body is either Uptight's own format:
//
//	{"hosts": [{"host": "db-01", "cpu_pct": 42.5, "memory_pct": 71,
//	  "io_pct": 3, "disks": [{"mount": "/", "used_pct": 64}]}]}
//
// or the JSON of Telegraf's http output (data_format = "json", batch
// format): {"metrics": [{"name": "cpu", "tags": {...}, "fields": {...},
// "timestamp": 1700000000}, ...]}, reading the cpu (cpu-total), mem, disk
// and diskio measurements and ignoring every other.

// MaxPushHosts caps the hosts of one push.
const MaxPushHosts = 2000

// pushBody is Uptight's own push format.
type pushBody struct {
	Hosts   []pushHost        `json:"hosts"`
	Metrics []json.RawMessage `json:"metrics"`
}

type pushHost struct {
	Host             string     `json:"host"`
	At               *time.Time `json:"at"`
	CPUPct           *float64   `json:"cpu_pct"`
	MemoryPct        *float64   `json:"memory_pct"`
	MemoryUsedBytes  uint64     `json:"memory_used_bytes"`
	MemoryTotalBytes uint64     `json:"memory_total_bytes"`
	IOPct            *float64   `json:"io_pct"`
	IODevice         string     `json:"io_device"`
	Disks            []pushDisk `json:"disks"`
}

type pushDisk struct {
	Mount         string   `json:"mount"`
	UsedPct       float64  `json:"used_pct"`
	InodesUsedPct *float64 `json:"inodes_used_pct"`
	FSType        string   `json:"fstype"`
	Device        string   `json:"device"`
	SizeBytes     uint64   `json:"size_bytes"`
	UsedBytes     uint64   `json:"used_bytes"`
	AvailBytes    uint64   `json:"avail_bytes"`
}

// telegrafMetric is one metric of Telegraf's JSON serializer.
type telegrafMetric struct {
	Name      string             `json:"name"`
	Tags      map[string]string  `json:"tags"`
	Fields    map[string]float64 `json:"fields"`
	Timestamp float64            `json:"timestamp"`
}

// IOCounters remembers the last diskio io_time counter of each host and
// device, so a Telegraf push can be turned into a busy %: io_time is
// milliseconds spent doing I/O since boot. The caller keeps one per
// source; it is not safe for concurrent use.
type IOCounters struct {
	last map[string]ioCounter
}

type ioCounter struct {
	ms float64
	at time.Time
}

// ParsePush decodes a push body into samples; now stamps a sample that
// carries no time. Each sample still has to pass Problems. counters is
// only used by the Telegraf format (nil: io is not reported).
func ParsePush(body []byte, now time.Time, counters *IOCounters) ([]Sample, error) {
	var b pushBody
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("malformed JSON: %w", err)
	}
	switch {
	case len(b.Hosts) > 0 && len(b.Metrics) > 0:
		return nil, errors.New(`send either "hosts" or "metrics", not both`)
	case len(b.Metrics) > 0:
		return parseTelegraf(b.Metrics, now, counters)
	case len(b.Hosts) == 0:
		return nil, errors.New(`no hosts: send {"hosts": [...]} or Telegraf's {"metrics": [...]}`)
	case len(b.Hosts) > MaxPushHosts:
		return nil, fmt.Errorf("at most %d hosts per push", MaxPushHosts)
	}
	out := make([]Sample, 0, len(b.Hosts))
	for _, h := range b.Hosts {
		s := Sample{Host: h.Host, At: now, CPU: h.CPUPct, Memory: h.MemoryPct, IO: h.IOPct,
			MemoryUsedBytes: h.MemoryUsedBytes, MemoryTotalBytes: h.MemoryTotalBytes, IODevice: h.IODevice}
		if h.At != nil && !h.At.IsZero() {
			s.At = clampTime(*h.At, now)
		}
		for _, d := range h.Disks {
			s.Disks = append(s.Disks, Disk{Mount: d.Mount, UsedPct: d.UsedPct, InodesUsedPct: d.InodesUsedPct,
				FSType: d.FSType, Device: d.Device, SizeBytes: d.SizeBytes, UsedBytes: d.UsedBytes, AvailBytes: d.AvailBytes})
		}
		out = append(out, s)
	}
	return out, nil
}

// clampTime keeps a reported time from the future: a clock running ahead
// must not make data look fresh for longer than it is.
func clampTime(t, now time.Time) time.Time {
	if t.After(now) {
		return now
	}
	return t
}

// telegrafTime reads a Telegraf timestamp in s, ms, µs or ns (by size).
func telegrafTime(ts float64, now time.Time) time.Time {
	if ts <= 0 || math.IsNaN(ts) || math.IsInf(ts, 0) {
		return now
	}
	var t time.Time
	switch {
	case ts > 1e17:
		t = time.Unix(0, int64(ts))
	case ts > 1e14:
		t = time.UnixMicro(int64(ts))
	case ts > 1e11:
		t = time.UnixMilli(int64(ts))
	default:
		t = time.Unix(int64(ts), 0)
	}
	return clampTime(t.UTC(), now)
}

// ignoredFS are pseudo and in-memory filesystems a disk check is no use on.
var ignoredFS = []string{"tmpfs", "devtmpfs", "overlay", "squashfs", "proc", "sysfs", "cgroup", "cgroup2",
	"devpts", "mqueue", "nsfs", "tracefs", "autofs", "ramfs", "fuse.lxcfs"}

func parseTelegraf(raw []json.RawMessage, now time.Time, counters *IOCounters) ([]Sample, error) {
	byHost := map[string]*Sample{}
	var order []string
	get := func(host string, at time.Time) *Sample {
		s, ok := byHost[host]
		if !ok {
			s = &Sample{Host: host, At: at}
			byHost[host] = s
			order = append(order, host)
		}
		if at.After(s.At) {
			s.At = at
		}
		return s
	}
	ioBusy := map[string]struct {
		pct float64
		dev string
	}{}
	for _, r := range raw {
		var m telegrafMetric
		if err := json.Unmarshal(r, &m); err != nil {
			return nil, fmt.Errorf("malformed metric: %w", err)
		}
		host := m.Tags["host"]
		if host == "" {
			continue // no host tag: nothing to file it under
		}
		at := telegrafTime(m.Timestamp, now)
		switch m.Name {
		case "cpu":
			idle, ok := m.Fields["usage_idle"]
			if m.Tags["cpu"] != "cpu-total" || !ok {
				continue
			}
			s := get(host, at)
			s.CPU = new(clamp(100 - idle))
		case "mem":
			used, ok := m.Fields["used_percent"]
			if !ok {
				continue
			}
			s := get(host, at)
			s.Memory = new(clamp(used))
			s.MemoryUsedBytes, s.MemoryTotalBytes = u64(m.Fields["used"]), u64(m.Fields["total"])
		case "disk":
			used, ok := m.Fields["used_percent"]
			path := m.Tags["path"]
			if !ok || path == "" || slices.Contains(ignoredFS, m.Tags["fstype"]) {
				continue
			}
			d := Disk{Mount: path, UsedPct: clamp(used), FSType: m.Tags["fstype"], Device: m.Tags["device"],
				SizeBytes: u64(m.Fields["total"]), UsedBytes: u64(m.Fields["used"]), AvailBytes: u64(m.Fields["free"])}
			if total := m.Fields["inodes_total"]; total > 0 {
				d.InodesUsedPct = new(clamp(100 * m.Fields["inodes_used"] / total))
			}
			s := get(host, at)
			if !slices.ContainsFunc(s.Disks, func(x Disk) bool { return x.Mount == path }) {
				s.Disks = append(s.Disks, d)
			}
		case "diskio":
			ms, ok := m.Fields["io_time"]
			dev := m.Tags["name"]
			if !ok || dev == "" || counters == nil {
				continue
			}
			get(host, at)
			if p, ok := counters.busy(host, dev, ms, at); ok {
				if cur, seen := ioBusy[host]; !seen || p > cur.pct {
					ioBusy[host] = struct {
						pct float64
						dev string
					}{p, dev}
				}
			}
		}
	}
	if len(order) > MaxPushHosts {
		return nil, fmt.Errorf("at most %d hosts per push", MaxPushHosts)
	}
	out := make([]Sample, 0, len(order))
	for _, h := range order {
		s := byHost[h]
		if b, ok := ioBusy[h]; ok {
			s.IO, s.IODevice = new(b.pct), b.dev
		}
		if s.CPU == nil && s.Memory == nil && s.IO == nil && len(s.Disks) == 0 {
			continue // only a first diskio counter so far
		}
		out = append(out, *s)
	}
	if len(out) == 0 && len(order) == 0 {
		return nil, errors.New("no usable metrics: expected Telegraf cpu, mem, disk or diskio metrics with a host tag")
	}
	return out, nil
}

// busy records ms at at for host's dev and returns the busy % since the
// previous counter, false on the first one or after a counter reset.
func (c *IOCounters) busy(host, dev string, ms float64, at time.Time) (float64, bool) {
	if c.last == nil {
		c.last = map[string]ioCounter{}
	}
	key := host + "\x00" + dev
	prev, ok := c.last[key]
	c.last[key] = ioCounter{ms: ms, at: at}
	if len(c.last) > 4*MaxPushHosts { // bound it: forget everything else
		c.last = map[string]ioCounter{key: {ms: ms, at: at}}
	}
	dt := at.Sub(prev.at).Seconds() * 1000
	if !ok || dt <= 0 || ms < prev.ms {
		return 0, false
	}
	return clamp(100 * (ms - prev.ms) / dt), true
}

func clamp(v float64) float64 {
	switch {
	case math.IsNaN(v) || v < 0:
		return 0
	case v > 100:
		return 100
	}
	return v
}

func u64(v float64) uint64 {
	if v <= 0 || math.IsNaN(v) || v >= math.MaxUint64 {
		return 0
	}
	return uint64(v)
}

// TrimHostList shortens hosts for a message: the first few, then "+N more".
func TrimHostList(hosts []string, max int) string {
	if len(hosts) <= max {
		return strings.Join(hosts, ", ")
	}
	return fmt.Sprintf("%s +%d more", strings.Join(hosts[:max], ", "), len(hosts)-max)
}
