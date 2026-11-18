package agent

import (
	"context"
	"log/slog"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/hostres"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// hostReadTimeout bounds one host sample read: under LXC, /proc/stat,
// /proc/meminfo and /proc/diskstats are served by lxcfs (FUSE), which can
// hang. Tests shorten it.
var hostReadTimeout = 2 * time.Second

// setHostMode sets where host measurements are read. A different source
// drops every sample, so counters read under one source never become the
// base of a window under another. A change of HostsContainers alone (a
// container started or stopped on the box) only updates the mode: it
// changes OOM wording, not what is read, and must not restart the window.
func (o *Observer) setHostMode(m hostres.Mode) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hostSet && o.hostMode.SameSource(m) {
		o.hostMode = m
		return
	}
	o.hostMode, o.hostSet = m, true
	o.hostRing.Reset()
}

// hostModeSet reports whether a host mode has been set.
func (o *Observer) hostModeSet() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.hostSet
}

// sampleHost takes one host sample stamped at, through the bounded caller:
// a hung read keeps one goroutine and adds no sample, and later passes fail
// at once with errStillBlocked until it returns. Nothing happens before a
// mode is set.
func (o *Observer) sampleHost(ctx context.Context, at time.Time) {
	o.mu.RLock()
	m, set := o.hostMode, o.hostSet
	o.mu.RUnlock()
	if !set {
		return
	}
	// s is written by the read goroutine; it is read only when do returned
	// nil, that is after the goroutine finished.
	var s hostres.Sample
	err := o.calls.do(ctx, "hostres", hostReadTimeout, func() error {
		s = hostres.Read(m, at)
		return nil
	})
	if err != nil {
		o.noteErrs("host measurements", map[string]string{"read": err.Error()})
		return
	}
	o.addHostSample(m, s)
	o.noteErrs("host measurements", nil)
}

// addHostSample stores s, read under m, unless the source has changed
// since.
func (o *Observer) addHostSample(m hostres.Mode, s hostres.Sample) {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.hostSet || !o.hostMode.SameSource(m) {
		return // read under a source that has since changed
	}
	o.hostRing.Add(s)
	o.hostReadAt = now
}

// hostSample is the newest sample and its mode; ok is false when there is
// none.
func (o *Observer) hostSample() (hostres.Sample, hostres.Mode, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	win := o.hostRing.Window(0)
	if len(win) == 0 {
		return hostres.Sample{}, o.hostMode, false
	}
	return win[len(win)-1], o.hostMode, true
}

// hostWindow returns the samples covering w (see hostres.Ring.Window) and
// their mode, or why there are none to trust.
func (o *Observer) hostWindow(w time.Duration) (win []hostres.Sample, mode hostres.Mode, why string) {
	o.mu.RLock()
	set, mode, at := o.hostSet, o.hostMode, o.hostReadAt
	if set {
		win = o.hostRing.Window(w)
	}
	o.mu.RUnlock()
	switch {
	case !set:
		return nil, mode, "host measurements not configured"
	case len(win) == 0:
		return nil, mode, "no samples yet"
	case o.StaleAfter > 0 && o.now().Sub(at) > o.StaleAfter:
		return nil, mode, "samples stale since " + at.Format(time.RFC3339)
	}
	return win, mode, ""
}

// hostThresholds returns s for kind with each invalid field group replaced
// by kind's default: a pair breaking 1 <= warn < crit <= 100, a window
// outside 1m..30m, a pressure threshold outside 0..100. nil gives the
// defaults.
func hostThresholds(kind string, s *agentproto.HostSpec) agentproto.HostSpec {
	def := agentproto.DefaultHostSpec(kind)
	if s == nil {
		return def
	}
	out := *s
	if !(1 <= out.WarnPct && out.WarnPct < out.CritPct && out.CritPct <= 100) {
		out.WarnPct, out.CritPct = def.WarnPct, def.CritPct
	}
	if w := time.Duration(out.WindowS) * time.Second; w < hostres.MinWindow || w > hostres.MaxWindow {
		out.WindowS = def.WindowS
	}
	if out.PressureWarnPct < 0 || out.PressureWarnPct > 100 {
		out.PressureWarnPct = def.PressureWarnPct
	}
	return out
}

// hostChecker evaluates kind (cpu, memory or io) over the observer's
// samples. It reads no file and runs no command: the observe loop samples.
func hostChecker(o *Observer, kind string, sp agentproto.HostSpec) check.Checker {
	window := time.Duration(sp.WindowS) * time.Second
	return checkerFunc(func(context.Context) check.Result {
		start := time.Now()
		win, mode, why := o.hostWindow(window)
		if why != "" {
			return unknown(why)
		}
		r := hostres.Evaluate(kind, win, sp, mode)
		r.At, r.Latency = start, time.Since(start)
		return r
	})
}

// hostRoot is the root host measurements are read under; "" means none.
func (a *Agent) hostRoot() string { return a.deps.ResRoot }

// hostNow stamps host samples.
func (a *Agent) hostNow() time.Time {
	if a.deps.HostClock != nil {
		return a.deps.HostClock()
	}
	return a.deps.Now()
}

// detectHost picks where host measurements are read, through the bounded
// caller like the reads: Detect reads /proc/self/cgroup and /proc/1/environ
// and lists cgroup directories, and runs on every discovery pass. It
// reports whether detection finished; on an error the previous mode stays.
func (a *Agent) detectHost(ctx context.Context) bool {
	root := a.hostRoot()
	if root == "" {
		return true
	}
	// m is written by the detect goroutine; it is read only when do
	// returned nil, that is after the goroutine finished.
	var m hostres.Mode
	err := a.obs.calls.do(ctx, "hostres-detect", hostReadTimeout, func() error {
		m = hostres.Detect(root, inContainer(root))
		return nil
	})
	if err != nil {
		a.obs.noteErrs("host detection", map[string]string{"detect": err.Error()})
		return false
	}
	a.obs.noteErrs("host detection", nil)
	a.obs.setHostMode(m)
	return true
}

// sampleHostPass is observe's host step: detect on the first pass and when
// discovery asked for it, then sample. observe holds obsMu, so detection and
// sampling never interleave with another pass. A redetect that did not
// finish is asked for again on the next pass.
func (a *Agent) sampleHostPass(ctx context.Context) {
	if a.hostRoot() == "" {
		return
	}
	redetect := a.redetectHost.Swap(false)
	if redetect || !a.obs.hostModeSet() {
		if !a.detectHost(ctx) && redetect {
			a.redetectHost.Store(true)
		}
	}
	a.obs.sampleHost(ctx, a.hostNow())
}

// hostInventory is the host resource items of the newest sample.
func (a *Agent) hostInventory() []agentproto.InventoryItem {
	s, m, ok := a.obs.hostSample()
	if !ok {
		return nil
	}
	return hostres.Inventory(s, m)
}

// discoverHost is the one-shot host inventory: detect and read once,
// bounded by hostReadTimeout. Any error gives no items.
func discoverHost(ctx context.Context, deps Deps) []agentproto.InventoryItem {
	root := deps.ResRoot
	if root == "" {
		return nil
	}
	now := deps.Now
	if deps.HostClock != nil {
		now = deps.HostClock
	}
	var (
		s hostres.Sample
		m hostres.Mode
	)
	err := (&bounded{}).do(ctx, "hostres", hostReadTimeout, func() error {
		m = hostres.Detect(root, inContainer(root))
		s = hostres.Read(m, now())
		return nil
	})
	if err != nil {
		slog.Warn("host measurements failed", "error", err)
		return nil
	}
	return hostres.Inventory(s, m)
}
