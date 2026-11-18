package hostres

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// Evaluate turns the window win (oldest first, as Ring.Window returns it)
// into a result for kind with spec sp (already valid) under mode m
// (Host.Source = m.Kind; m.HostsContainers sets the OOM wording).
// At and Latency are left zero.
//
// Averages come from counter deltas between the window's start and the
// newest sample (memory: the mean of the gauge). The start is the newest
// sample at or before newest-window, moved later past a counter that went
// down (a reset). Until the window is covered the result is a warm-up
// unknown, except that an OOM kill gives a warning at once.
func Evaluate(kind string, win []Sample, sp agentproto.HostSpec, m Mode) check.Result {
	h := &check.HostInfo{Kind: kind, Source: m.Kind, WindowS: sp.WindowS}
	res := check.Result{Status: check.StatusUnknown, Host: h}
	if len(win) == 0 {
		res.Message = "no samples yet"
		return res
	}
	newest := win[len(win)-1]
	if e := newest.Errs[kind]; e != "" {
		res.Message = kind + ": " + e
		return res
	}
	if !usable(kind, newest, newest) {
		res.Message = kind + ": no reading"
		if kind != "cpu" && kind != "memory" && kind != "io" {
			res.Message = "unknown host kind " + strconv.Quote(kind)
		}
		return res
	}

	w := time.Duration(sp.WindowS) * time.Second
	ss := win[startIndex(kind, win, baseIndex(win, newest.At.Add(-w)), m):]
	for len(ss) > 1 && !usable(kind, ss[0], newest) {
		ss = ss[1:]
	}
	covered := newest.At.Sub(ss[0].At)
	h.CoveredS = int(covered / time.Second)
	full := covered >= w
	h.PressurePct = pressurePct(ss, kind)

	var e measure
	switch kind {
	case "cpu":
		e = measureCPU(ss, m, h)
	case "memory":
		e = measureMemory(ss, h)
	case "io":
		e = measureIO(ss, m, h)
	}
	h.Pct = e.pct

	oom := 0
	if h.OOMKills != nil {
		oom = *h.OOMKills
	}
	span := w
	label := shortDur(w) + " avg"
	status := check.StatusUp
	switch {
	case !full && oom > 0:
		// An OOM kill is never hidden by a warm-up; the partial average
		// does not set the status.
		span = covered.Truncate(time.Second)
		label = shortDur(covered) + " avg so far"
	case !full:
		h.WarmingUp = true
		res.Message = fmt.Sprintf("collecting samples: %s of the %s window", shortDur(covered), shortDur(w))
		if e.pct != nil {
			res.Message += "; " + e.soFar
		}
		return res
	case e.pct != nil && !h.HostDevice:
		status = level(*e.pct, sp.WarnPct, sp.CritPct)
	}

	msg := e.text(label, span)
	if p := h.PressurePct; p != nil && sp.PressureWarnPct > 0 && *p >= sp.PressureWarnPct {
		status = check.Worst(status, check.StatusWarning)
		if !e.pressureInText {
			msg += "; " + pressureText(kind, *p, span)
		}
	}
	if oom > 0 {
		status = check.Worst(status, check.StatusWarning)
		times := "times"
		if oom == 1 {
			times = "time"
		}
		msg += fmt.Sprintf("; OOM killer ran %d %s since %s UTC", oom, times, ss[0].At.UTC().Format("15:04:05"))
		if m.HostsContainers {
			msg += " (including inside containers)"
		}
	}
	res.Status, res.Message = status, msg
	return res
}

// measure is one kind's figures over a window.
type measure struct {
	pct            *int
	soFar          string                                        // the warm-up phrase: "cpu 34% busy so far"
	text           func(label string, span time.Duration) string // the result's main text
	pressureInText bool                                          // text already states the pressure
}

// usable reports whether s can start kind's window ending at newest.
func usable(kind string, s, newest Sample) bool {
	switch kind {
	case "cpu":
		return s.CPU != nil
	case "memory":
		return s.Mem != nil
	case "io":
		return newest.IOTicks == nil || s.IOTicks != nil
	}
	return false
}

// startIndex moves the window start from base to the later sample of the
// last pair whose start-moving counter went down: cpu Busy (and Total in
// host mode), memory OOMKills. io never moves the start.
func startIndex(kind string, win []Sample, base int, m Mode) int {
	start := base
	prev := -1
	for i := base; i < len(win); i++ {
		s := win[i]
		switch kind {
		case "cpu":
			if s.CPU == nil {
				continue
			}
			if prev >= 0 {
				a := win[prev].CPU
				if s.CPU.Busy < a.Busy || (m.Kind == ModeHost && s.CPU.Total < a.Total) {
					start = i
				}
			}
		case "memory":
			if s.OOMKills == nil {
				continue
			}
			if prev >= 0 && *s.OOMKills < *win[prev].OOMKills {
				start = i
			}
		default:
			return base
		}
		prev = i
	}
	return start
}

// pressurePct is the share of the window's wall time in which some tasks
// stalled on kind, from the PSI some total; nil when the start or newest
// sample lacks it, or it went down between two consecutive samples.
func pressurePct(ss []Sample, kind string) *int {
	first, newest := ss[0], ss[len(ss)-1]
	a, ok1 := first.Pressure[kind]
	b, ok2 := newest.Pressure[kind]
	wall := newest.At.Sub(first.At).Microseconds()
	if !ok1 || !ok2 || wall <= 0 {
		return nil
	}
	prev := a
	for _, s := range ss[1:] {
		v, ok := s.Pressure[kind]
		if !ok {
			continue
		}
		if v < prev {
			return nil
		}
		prev = v
	}
	return new(pctOf(float64(b-a), float64(wall)))
}

func measureCPU(ss []Sample, m Mode, h *check.HostInfo) measure {
	first, newest := ss[0], ss[len(ss)-1]
	c := newest.CPU
	h.CPUs, h.Limited = c.CPUs, c.Limited
	var e measure
	if len(ss) >= 2 {
		busy := float64(c.Busy - first.CPU.Busy)
		if m.Kind == ModeHost {
			e.pct = new(pctOf(busy, float64(c.Total-first.CPU.Total)))
		} else {
			cpus := c.CPUs
			if cpus <= 0 {
				cpus = 1
			}
			e.pct = new(pctOf(busy, float64(newest.At.Sub(first.At).Microseconds())*cpus))
		}
		e.soFar = fmt.Sprintf("cpu %d%% busy so far", *e.pct)
	}
	of := cpusText(c.CPUs)
	if c.Limited {
		of = "of container limit " + of
	}
	e.text = func(label string, _ time.Duration) string {
		return fmt.Sprintf("cpu %d%% busy (%s, %s)", deref(e.pct), label, of)
	}
	return e
}

func measureMemory(ss []Sample, h *check.HostInfo) measure {
	newest := ss[len(ss)-1]
	var sumPct, sumUsed float64
	n := 0
	for _, s := range ss {
		if s.Mem == nil || s.Mem.Total == 0 {
			continue
		}
		sumPct += 100 * float64(s.Mem.Used) / float64(s.Mem.Total)
		sumUsed += float64(s.Mem.Used)
		n++
	}
	var e measure
	if n > 0 {
		e.pct = new(pctOf(sumPct/float64(n), 100))
		h.UsedBytes = uint64(math.Round(sumUsed / float64(n)))
		e.soFar = fmt.Sprintf("memory %d%% used so far", *e.pct)
	}
	h.TotalBytes, h.Limited = newest.Mem.Total, newest.Mem.Limited
	if a, b := ss[0].OOMKills, newest.OOMKills; a != nil && b != nil && *b >= *a {
		h.OOMKills = new(int(min(*b-*a, math.MaxInt32)))
	}
	e.text = func(label string, _ time.Duration) string {
		return fmt.Sprintf("memory %d%% used (%s, %s)", deref(e.pct), bytesText(h.UsedBytes, h.TotalBytes, h.Limited), label)
	}
	return e
}

func measureIO(ss []Sample, m Mode, h *check.HostInfo) measure {
	first, newest := ss[0], ss[len(ss)-1]
	var e measure
	if newest.IOTicks == nil {
		// A container whose /proc/diskstats is unreadable: only the
		// cgroup's io pressure is known.
		p := h.PressurePct
		e.pressureInText = p != nil
		e.text = func(_ string, span time.Duration) string {
			if p == nil {
				return "io: host disks not visible"
			}
			return pressureText("io", *p, span) + " (host disks not visible)"
		}
		return e
	}

	wall := newest.At.Sub(first.At).Milliseconds()
	best, bestPct := "", -1
	if wall > 0 {
		for dev, end := range newest.IOTicks {
			start, ok := first.IOTicks[dev]
			if !ok || end < start || decreased(ss, dev) {
				continue
			}
			p := pctOf(float64(end-start), float64(wall))
			if p > bestPct || (p == bestPct && dev < best) {
				best, bestPct = dev, p
			}
		}
	}
	if best == "" {
		e.text = func(string, time.Duration) string { return "io: no disk activity visible" }
		return e
	}
	h.Device = best
	h.HostDevice = m.Kind != ModeHost
	e.pct = new(bestPct)
	what := "disk " + best
	if h.HostDevice {
		what = "host " + what
	}
	e.soFar = fmt.Sprintf("%s %d%% busy so far", what, bestPct)
	e.text = func(label string, _ time.Duration) string {
		return fmt.Sprintf("%s %d%% busy (%s)", what, bestPct, label)
	}
	return e
}

// decreased reports whether dev's io_ticks went down between two
// consecutive samples that list it (a wrap or a re-created device).
func decreased(ss []Sample, dev string) bool {
	var prev uint64
	seen := false
	for _, s := range ss {
		v, ok := s.IOTicks[dev]
		if !ok {
			continue
		}
		if seen && v < prev {
			return true
		}
		prev, seen = v, true
	}
	return false
}

// pctOf is 100*part/whole rounded half away from zero and clamped to
// 0..100; 0 when whole is not positive.
func pctOf(part, whole float64) int {
	if whole <= 0 {
		return 0
	}
	return max(0, min(100, int(math.Round(100*part/whole))))
}

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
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

func pressureText(kind string, p int, span time.Duration) string {
	return fmt.Sprintf("%s pressure: tasks stalled %d%% of the last %s", kind, p, longDur(span))
}

// shortDur is a duration as 5m, 1m30s or 0s, in whole seconds.
func shortDur(d time.Duration) string {
	s := d.Truncate(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// longDur is a duration as "5 minutes" or "1 minute" when it is whole
// minutes, else as shortDur.
func longDur(d time.Duration) string {
	d = d.Truncate(time.Second)
	if d <= 0 || d%time.Minute != 0 {
		return shortDur(d)
	}
	if n := int(d / time.Minute); n != 1 {
		return strconv.Itoa(n) + " minutes"
	}
	return "1 minute"
}

// cpusText is "4 CPUs", "1 CPU" or "1.5 CPUs" (at most two decimals).
func cpusText(v float64) string {
	v = math.Round(v*100) / 100
	s := strconv.FormatFloat(v, 'f', -1, 64)
	if v == 1 {
		return s + " CPU"
	}
	return s + " CPUs"
}

// bytesText is "7.3 of 8.0 GiB", in one unit chosen by total (MiB below
// 1 GiB, GiB below 1 TiB, else TiB), with " limit" for a cgroup limit.
func bytesText(used, total uint64, limited bool) string {
	div, unit := float64(1<<40), "TiB"
	switch {
	case total < 1<<30:
		div, unit = 1<<20, "MiB"
	case total < 1<<40:
		div, unit = 1<<30, "GiB"
	}
	s := fmt.Sprintf("%.1f of %.1f %s", float64(used)/div, float64(total)/div, unit)
	if limited {
		s += " limit"
	}
	return s
}
