// Package hostsource turns host metrics reported by a data source (the push
// API, or a Prometheus or InfluxDB pull in the Pro edition) into cpu,
// memory, io and disk check results. It is pure: it reads no clock and
// does no I/O, so the server and the Pro pullers share it.
package hostsource

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

// Limits on one sample.
const (
	MaxDisksPerHost = 64
	maxHostLen      = 63
	maxMountLen     = 256
)

// Sample is what a source reports for one host at one time. A nil metric
// was not reported: its check is left alone (and goes stale), never set
// down.
type Sample struct {
	Host string
	At   time.Time
	// CPU and IO are busy %, Memory used %, each 0..100.
	CPU, Memory, IO *float64
	// MemoryUsedBytes and MemoryTotalBytes are optional detail.
	MemoryUsedBytes, MemoryTotalBytes uint64
	// IODevice is the busiest disk, optional detail.
	IODevice string
	Disks    []Disk
}

// Disk is one filesystem of a Sample.
type Disk struct {
	Mount         string
	UsedPct       float64
	InodesUsedPct *float64
	// Optional detail.
	FSType, Device                   string
	SizeBytes, UsedBytes, AvailBytes uint64
}

// Measurement is one check's result from a sample.
type Measurement struct {
	// Check is the check name: <host>:cpu, <host>:memory, <host>:io or
	// <host>:disk:<mount slug>, as for an agent's checks.
	Check string
	// Type is cpu, memory, io or disk; Host the normalised host name;
	// Target the mount of a disk check, else the type.
	Type, Host, Target string
	Result             check.Result
}

// HostName normalises a reported host name into the check name prefix:
// lower case, a trailing :port dropped (Prometheus instance labels), and
// characters outside [a-z0-9._-] turned into '-'. ok is false when
// nothing usable is left.
func HostName(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	// Drop a :port: host:port, or [v6]:port. A bare IPv6 address keeps
	// its colons (Slug turns them into '-').
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	h = strings.Trim(h, ".")
	if h == "" {
		return "", false
	}
	s := agents.Slug(h)
	if len(s) > maxHostLen {
		s = strings.TrimRight(s[:maxHostLen], "-.")
	}
	if s == "" || s == "x" && h != "x" {
		return "", false
	}
	return s, true
}

// Problems returns what is wrong with s as reported, each one sentence; a
// sample with problems is rejected whole, so a broken script is noticed.
func Problems(s Sample) []string {
	var out []string
	if _, ok := HostName(s.Host); !ok {
		out = append(out, fmt.Sprintf("host %q is not a usable host name", s.Host))
	}
	for _, m := range []struct {
		name string
		v    *float64
	}{{"cpu", s.CPU}, {"memory", s.Memory}, {"io", s.IO}} {
		if m.v != nil && !validPct(*m.v) {
			out = append(out, fmt.Sprintf("%s must be a percentage between 0 and 100", m.name))
		}
	}
	if len(s.Disks) > MaxDisksPerHost {
		out = append(out, fmt.Sprintf("at most %d disks per host", MaxDisksPerHost))
	}
	seen := map[string]bool{}
	for i, d := range s.Disks {
		switch {
		case d.Mount == "" || d.Mount[0] != '/' || len(d.Mount) > maxMountLen:
			out = append(out, fmt.Sprintf("disks[%d]: mount must be an absolute path", i))
		case seen[d.Mount]:
			out = append(out, fmt.Sprintf("disks[%d]: mount %s listed twice", i, d.Mount))
		}
		seen[d.Mount] = true
		if !validPct(d.UsedPct) {
			out = append(out, fmt.Sprintf("disks[%d]: used_pct must be a percentage between 0 and 100", i))
		}
		if d.InodesUsedPct != nil && !validPct(*d.InodesUsedPct) {
			out = append(out, fmt.Sprintf("disks[%d]: inodes_used_pct must be a percentage between 0 and 100", i))
		}
	}
	return out
}

func validPct(v float64) bool { return !math.IsNaN(v) && v >= 0 && v <= 100 }

// pct rounds a percentage the way the agent reports it.
func pct(v float64) int { return int(math.Round(v)) }

// level is the status of value against warn and crit (a crit of 0 or less
// never goes down; a warn of 0 or less never warns).
func level(v, warn, crit int) check.Status {
	switch {
	case crit > 0 && v >= crit:
		return check.StatusDown
	case warn > 0 && v >= warn:
		return check.StatusWarning
	}
	return check.StatusUp
}

// Evaluate returns the measurements of s for src, with thresholds over
// discovery d: one per reported metric, in a stable order (cpu, memory,
// io, then disks by mount). s must have no Problems.
func Evaluate(src config.Source, d config.Discovery, s Sample) []Measurement {
	host, _ := HostName(s.Host)
	var out []Measurement
	for _, k := range []struct {
		kind string
		v    *float64
	}{{"cpu", s.CPU}, {"memory", s.Memory}, {"io", s.IO}} {
		if k.v == nil {
			continue
		}
		th := src.HostThresholds(d, k.kind)
		p := pct(*k.v)
		h := &check.HostInfo{Kind: k.kind, Source: "source " + src.Name, Pct: &p,
			WindowS: int(th.Window / time.Second), CoveredS: int(th.Window / time.Second)}
		detail := ""
		switch k.kind {
		case "memory":
			h.UsedBytes, h.TotalBytes = s.MemoryUsedBytes, s.MemoryTotalBytes
			if s.MemoryTotalBytes >= minSizeDetail {
				div, unit := sizeUnit(s.MemoryTotalBytes)
				detail = fmt.Sprintf(" (%.1f of %.1f %s)", float64(s.MemoryUsedBytes)/div, float64(s.MemoryTotalBytes)/div, unit)
			}
		case "io":
			h.Device = s.IODevice
			if s.IODevice != "" {
				detail = " (" + s.IODevice + ")"
			}
		}
		verb := "busy"
		if k.kind == "memory" {
			verb = "used"
		}
		out = append(out, Measurement{
			Check: agents.DiscoveredName(host, k.kind, k.kind), Type: k.kind, Host: host, Target: k.kind,
			Result: check.Result{Status: level(p, th.WarnPct, th.CritPct), At: s.At, Host: h,
				Message: fmt.Sprintf("%s %d%% %s%s, from %s", k.kind, p, verb, detail, src.Name)},
		})
	}
	disks := slices.Clone(s.Disks)
	slices.SortFunc(disks, func(a, b Disk) int { return cmp.Compare(a.Mount, b.Mount) })
	th := src.DiskThresholds(d)
	for _, dk := range disks {
		info := &check.DiskInfo{Mount: dk.Mount, FSType: dk.FSType, Device: dk.Device, SizeBytes: dk.SizeBytes,
			UsedBytes: dk.UsedBytes, AvailBytes: dk.AvailBytes, UsedPct: pct(dk.UsedPct)}
		msg := fmt.Sprintf("%s %d%% used", dk.Mount, info.UsedPct)
		if dk.SizeBytes >= minSizeDetail {
			div, unit := sizeUnit(dk.SizeBytes)
			msg += fmt.Sprintf(" (%.1f of %.1f %s, %.1f %s free)", float64(dk.UsedBytes)/div,
				float64(dk.SizeBytes)/div, unit, float64(dk.AvailBytes)/div, unit)
		}
		status := level(info.UsedPct, th.WarnPct, th.CritPct)
		if dk.InodesUsedPct != nil {
			ip := pct(*dk.InodesUsedPct)
			info.InodesUsedPct = &ip
			if is := level(ip, th.InodeWarnPct, th.InodeCritPct); is != check.StatusUp && check.Worst(status, is) == is {
				msg += fmt.Sprintf(", inodes %d%% used", ip)
				status = is
			}
		}
		out = append(out, Measurement{
			Check: agents.DiscoveredName(host, "disk", dk.Mount), Type: "disk", Host: host, Target: dk.Mount,
			Result: check.Result{Status: status, At: s.At, Disk: info, Message: msg + ", from " + src.Name},
		})
	}
	return out
}

// minSizeDetail is the smallest total a message shows sizes for: anything
// smaller is not a real memory or filesystem size (a script sending GiB
// where bytes are due), and would read "0.0 of 0.0".
const minSizeDetail = 1 << 20

// sizeUnit picks the divisor and unit for size, as the agent's disk
// messages do: MiB below 1 GiB, GiB below 1 TiB, else TiB.
func sizeUnit(size uint64) (float64, string) {
	switch {
	case size < 1<<30:
		return 1 << 20, "MiB"
	case size < 1<<40:
		return 1 << 30, "GiB"
	}
	return 1 << 40, "TiB"
}

// Stale is the result of a check whose metric has not been reported since
// last: unknown, which the engine turns into a "no data" warning after
// fail_threshold results.
func Stale(src config.Source, last, now time.Time) check.Result {
	return check.Result{Status: check.StatusUnknown, At: now,
		Message: fmt.Sprintf("no data from source %s since %s", src.Name, last.UTC().Format(time.RFC3339))}
}
