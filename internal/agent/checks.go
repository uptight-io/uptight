package agent

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agent/hostres"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/check/httpflow"
	"uptight.io/uptight/internal/check/tcp"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
)

// Observer holds the latest process and pm2 snapshot. The agent's observe
// loop refreshes it; checkers read it.
type Observer struct {
	mu     sync.RWMutex
	Procs  map[string][]discover.Process // key "kind|identity"
	PM2    map[string]discover.PM2App
	Runner discover.Runner // for systemd show at check time
	// StaleAfter, when set, makes the process and pm2 checks report Unknown
	// once the snapshot is older than this (the agent uses 3 observe
	// intervals).
	StaleAfter time.Duration
	Now        func() time.Time // default time.Now
	// Statfs measures a mounted filesystem for disk checks (nil: Statfs).
	Statfs func(path string) (FSStats, error)

	pm2Errs    map[string]string // PM2_HOME (or "pid N") -> why its apps are unknown
	observedAt time.Time

	// The mount table, refreshed by every observe pass, even when procfs
	// fails. The disk checks' StaleAfter applies to mountsAt.
	mounts   map[string]discover.MountStack // by mount point
	mountsAt time.Time
	mountErr error
	calls    bounded // statfs and stat calls, one per mount point at a time; the host read

	// Host resource samples. hostMode and hostSet change only under mu;
	// hostRing has its own lock and is reset under mu when the mode changes.
	hostMode   hostres.Mode
	hostSet    bool
	hostRing   hostres.Ring
	hostReadAt time.Time // o.now() when the last sample was stored

	logMu   sync.Mutex
	lastErr map[string]map[string]string // group -> key -> last logged error

	// subs are the agent's subsystems, which build the checkers of their
	// own kinds (container and container-runtime, in containers.go).
	subs []Subsystem
}

// noteErrs logs the errors of one group (for example every pm2 daemon) only
// when they change: a new or different error at WARN, a cleared one at INFO.
func (o *Observer) noteErrs(group string, errs map[string]string) {
	o.logMu.Lock()
	defer o.logMu.Unlock()
	if o.lastErr == nil {
		o.lastErr = map[string]map[string]string{}
	}
	last := o.lastErr[group]
	keys := make([]string, 0, len(errs))
	for k := range errs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if last[k] != errs[k] {
			slog.Warn(group+" failed", "key", k, "error", errs[k])
		}
	}
	gone := make([]string, 0, len(last))
	for k := range last {
		if _, ok := errs[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		slog.Info(group+" recovered", "key", k)
	}
	o.lastErr[group] = maps.Clone(errs)
}

func (o *Observer) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Update replaces the snapshot.
func (o *Observer) Update(procs map[string][]discover.Process, pm2 map[string]discover.PM2App) {
	o.update(procs, pm2, nil)
}

func (o *Observer) update(procs map[string][]discover.Process, pm2 map[string]discover.PM2App, pm2Errs map[string]string) {
	now := o.now()
	o.mu.Lock()
	o.Procs, o.PM2, o.pm2Errs, o.observedAt = procs, pm2, pm2Errs, now
	o.mu.Unlock()
}

// stale returns why the snapshot cannot be trusted, or "".
func (o *Observer) stale() string {
	if o.StaleAfter <= 0 {
		return ""
	}
	o.mu.RLock()
	at := o.observedAt
	o.mu.RUnlock()
	if at.IsZero() {
		return "no process observation yet"
	}
	if o.now().Sub(at) > o.StaleAfter {
		return "observation stale since " + at.Format(time.RFC3339)
	}
	return ""
}

func (o *Observer) procs(key string) []discover.Process {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return append([]discover.Process(nil), o.Procs[key]...)
}

func (o *Observer) pm2App(name string) (discover.PM2App, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	a, ok := o.PM2[name]
	return a, ok
}

// pm2Err returns one pm2 daemon's error (the first by key), or "". Apps are
// merged across daemons, so any daemon error leaves a missing app unknown.
func (o *Observer) pm2Err() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if len(o.pm2Errs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(o.pm2Errs))
	for k := range o.pm2Errs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return o.pm2Errs[keys[0]]
}

func (o *Observer) runner() discover.Runner {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.Runner
}

// checkerFunc adapts a function to check.Checker.
type checkerFunc func(ctx context.Context) check.Result

func (f checkerFunc) Run(ctx context.Context) check.Result { return f(ctx) }

func unknown(msg string) check.Result {
	return check.Result{Status: check.StatusUnknown, Message: msg, At: time.Now()}
}

// expandLocal expands ${secret:x} with res. The error text is exactly
// `secret "x" not found`.
func expandLocal(s string, res secrets.Resolver) (string, error) {
	for _, n := range secrets.Refs(s) {
		if _, ok := res.Lookup(n); !ok {
			return "", fmt.Errorf("secret %q not found", n)
		}
	}
	return secrets.Expand(s, res)
}

// BuildChecker builds the checker for one assigned spec. Target and HealthURL
// are expanded with the local resolver at build time; a missing secret yields
// a checker that reports Unknown. Every message and step it returns is
// scrubbed of the secret values it used, and a result's container detail
// (and message) of every secret value the agent knows.
//
// Probes follow pc: no link-local addresses unless allowed, only the allowed
// hosts when set, and a ${secret:x} only towards loopback or
// probes.secret_hosts (otherwise the check reports Unknown "secret not
// allowed for host").
//
// A probe spec (Kind "probe", an outside check run from this agent) is
// built by buildProbe instead.
func BuildChecker(spec agentproto.CheckSpec, o *Observer, res secrets.Resolver, pc ProbeConfig) (check.Checker, error) {
	if res == nil {
		res, _ = secrets.NewResolver("")
	}
	if spec.Kind == probeKind {
		// An outside check run from here (run_from). It scrubs its own
		// results and applies the probes policy to every connection.
		return buildProbe(spec, res, pc), nil
	}
	var values []string
	for _, s := range []string{spec.Target, spec.HealthURL} {
		for _, n := range secrets.Refs(s) {
			if v, ok := res.Lookup(n); ok {
				values = append(values, v)
			}
		}
	}
	sc := secrets.NewScrubber(values)

	target, err := expandLocal(spec.Target, res)
	if err != nil {
		return misconfigured(err), nil
	}
	healthURL, err := expandLocal(spec.HealthURL, res)
	if err != nil {
		return misconfigured(err), nil
	}
	timeout := time.Duration(spec.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// A secret goes only to loopback or a probes.secret_hosts host. Checked
	// on the expanded value, so a secret in the host part counts too.
	targetHost := ""
	switch spec.Kind {
	case "http":
		targetHost = urlHost(target)
	case "tcp":
		targetHost = tcpHost(target)
	}
	if (len(secrets.Refs(spec.Target)) > 0 && (spec.Kind == "http" || spec.Kind == "tcp") && !pc.secretAllowed(targetHost)) ||
		(len(secrets.Refs(spec.HealthURL)) > 0 && !pc.secretAllowed(urlHost(healthURL))) {
		return checkerFunc(func(context.Context) check.Result { return unknown("secret not allowed for host") }), nil
	}
	dial := pc.dialContext(timeout)

	var inner check.Checker
	switch spec.Kind {
	case "tcp":
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			return nil, fmt.Errorf("tcp target %q: %w", spec.Target, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("tcp target %q: bad port", spec.Target)
		}
		maxMS := 0
		if spec.Expect != nil {
			maxMS = spec.Expect.MaxMS
		}
		probe := tcp.New(host, port, "", "", timeout, maxMS, nil)
		inner = checkerFunc(func(ctx context.Context) check.Result {
			if why := pc.tcpGuard(ctx, host); why != "" {
				return check.Result{Status: check.StatusDown, Message: "connect to " + target + " refused: " + why, At: time.Now()}
			}
			return probe.Run(ctx)
		})
	case "http":
		f, err := newGet(target, spec.Expect, timeout, spec.CertWarnDays, sc, dial)
		if err != nil {
			return misconfigured(err), nil
		}
		inner = f
	case "pm2", "java", "node", "systemd":
		var state func(ctx context.Context) (check.Status, string)
		switch spec.Kind {
		case "pm2":
			state = pm2State(o, target)
		case "systemd":
			state = systemdState(o, target)
		default:
			state = procState(o, spec.Kind+"|"+target)
		}
		var health *httpflow.Flow
		if healthURL != "" {
			health, err = newGet(healthURL, spec.Expect, timeout, spec.CertWarnDays, sc, dial)
			if err != nil {
				return misconfigured(err), nil
			}
		}
		inner = checkerFunc(func(ctx context.Context) check.Result {
			start := time.Now()
			st, msg := state(ctx)
			res := check.Result{Status: st, Message: msg, At: start}
			if health != nil {
				hr := health.Run(ctx)
				res.Status = check.Worst(st, hr.Status)
				res.Message = msg + " · " + hr.Message
				res.Steps = hr.Steps
				res.Certs = hr.Certs
				res.Timing = hr.Timing
			}
			res.Latency = time.Since(start)
			return res
		})
	case "disk":
		// Target is a mount point; HealthURL and Expect do not apply.
		inner = diskChecker(o, target, thresholds(spec.Disk))
	case "cpu", "memory", "io":
		// Measured from the observe loop's samples; Target, HealthURL and
		// Expect do not apply.
		inner = hostChecker(o, spec.Kind, hostThresholds(spec.Kind, spec.Host))
	default:
		c, ok := subsystemChecker(o.subs, spec)
		if !ok {
			return nil, fmt.Errorf("unknown check kind %q", spec.Kind)
		}
		inner = c
	}
	// Container detail carries text the containers printed (the health
	// output), which no reference names: it is scrubbed of every secret
	// value the agent knows (the secrets file and UPTIGHT_SECRET_*).
	local := sync.OnceValue(func() *secrets.Scrubber {
		return secrets.NewScrubber(append(slices.Clone(values), secrets.AllValues(res)...))
	})
	return checkerFunc(func(ctx context.Context) check.Result {
		r := inner.Run(ctx)
		if r.Container != nil {
			r.Container = scrubContainerInfo(r.Container, local())
			r.Message = local().Scrub(r.Message)
		}
		r.Message = sc.Scrub(r.Message)
		if len(r.Steps) > 0 {
			steps := make([]check.StepResult, len(r.Steps))
			for i, s := range r.Steps {
				s.Message, s.URL, s.Body = sc.Scrub(s.Message), sc.Scrub(s.URL), sc.Scrub(s.Body)
				steps[i] = s
			}
			r.Steps = steps
		}
		return r
	}), nil
}

func misconfigured(err error) check.Checker {
	msg := "misconfigured: " + err.Error()
	return checkerFunc(func(context.Context) check.Result { return unknown(msg) })
}

// newGet builds a one-step GET flow; certWarnDays 0 means httpflow's default
// (config.DefaultCertWarnDays).
func newGet(url string, e *agentproto.Expect, timeout time.Duration, certWarnDays int, sc *secrets.Scrubber,
	dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*httpflow.Flow, error) {
	var ex config.Expect
	if e != nil {
		set, err := config.ParseStatusSet(e.Status)
		if err != nil {
			return nil, err
		}
		ex = config.Expect{Status: set, BodyContains: e.BodyContains, MaxMS: e.MaxMS}
	}
	return httpflow.New([]config.Step{{Method: "GET", URL: url, Expect: ex}}, httpflow.Options{Timeout: timeout,
		CertWarnDays: certWarnDays, Scrubber: sc, DialContext: dial})
}

func procState(o *Observer, key string) func(context.Context) (check.Status, string) {
	return func(context.Context) (check.Status, string) {
		if why := o.stale(); why != "" {
			return check.StatusUnknown, why
		}
		ps := o.procs(key)
		if len(ps) == 0 {
			return check.StatusDown, "process not running"
		}
		pids := make([]int, len(ps))
		for i, p := range ps {
			pids[i] = p.PID
		}
		sort.Ints(pids)
		s := make([]string, len(pids))
		for i, p := range pids {
			s[i] = strconv.Itoa(p)
		}
		return check.StatusUp, "running · pid " + strings.Join(s, ", ")
	}
}

// A crash loop is a service that keeps restarting: it is running at almost
// every look, so each restart alone is one warning result between up results
// and never reaches fail_threshold. restartLoop remembers the runs at which
// the restart counter went up; while loopWarn of them fall inside loopWindow
// the check stays a warning, and from loopDown it is down. Runs are counted,
// not restarts: a deploy restarts every instance at once and is one run.
const (
	loopWindow = 10 * time.Minute
	loopWarn   = 3
	loopDown   = 6
)

type restartEvent struct {
	at time.Time
	n  int // how far the counter went up
}

type restartLoop struct{ events []restartEvent }

// note records that the counter went up by n (0: it did not) at at, forgets
// what is older than loopWindow, and returns how many runs saw restarts
// inside the window and how many restarts those were.
func (l *restartLoop) note(at time.Time, n int) (runs, restarts int) {
	l.events = slices.DeleteFunc(l.events, func(e restartEvent) bool { return at.Sub(e.at) >= loopWindow })
	if n > 0 {
		l.events = append(l.events, restartEvent{at, n})
	}
	for _, e := range l.events {
		restarts += e.n
	}
	return len(l.events), restarts
}

// loopResult is the crash-loop verdict for runs and restarts, with state the
// service's state right now; ok is false below loopWarn.
func loopResult(runs, restarts int, state string) (check.Status, string, bool) {
	if runs < loopWarn {
		return 0, "", false
	}
	st := check.StatusWarning
	if runs >= loopDown {
		st = check.StatusDown
	}
	return st, fmt.Sprintf("crash loop: %d restarts in the last %s (%s now)", restarts,
		strings.TrimSuffix(loopWindow.String(), "0s"), state), true
}

func pm2State(o *Observer, name string) func(context.Context) (check.Status, string) {
	var mu sync.Mutex
	prev := -1 // restarts at the previous run; -1 until the baseline is set
	var loop restartLoop
	return func(context.Context) (check.Status, string) {
		if why := o.stale(); why != "" {
			return check.StatusUnknown, why
		}
		a, ok := o.pm2App(name)
		mu.Lock()
		last := prev
		runs, restarts := 0, 0
		if ok {
			prev = a.Restarts
			up := 0
			if last >= 0 && a.Restarts > last {
				up = a.Restarts - last
			}
			runs, restarts = loop.note(o.now(), up)
		}
		mu.Unlock()
		if !ok {
			if err := o.pm2Err(); err != "" {
				return check.StatusUnknown, "pm2 query failed: " + err
			}
			return check.StatusDown, "pm2 app " + name + " not running"
		}
		if a.Online == 0 {
			return check.StatusDown, fmt.Sprintf("status %s · %d restarts", strings.Join(a.Statuses, "/"), a.Restarts)
		}
		if st, msg, ok := loopResult(runs, restarts, "online"); ok {
			return st, msg
		}
		if a.Online < a.Instances {
			return check.StatusWarning, fmt.Sprintf("%d/%d instances online", a.Online, a.Instances)
		}
		if last >= 0 && a.Restarts > last {
			return check.StatusWarning, fmt.Sprintf("restarted (%d restarts)", a.Restarts)
		}
		return check.StatusUp, fmt.Sprintf("online · %d instances", a.Instances)
	}
}

func systemdState(o *Observer, unitName string) func(context.Context) (check.Status, string) {
	var mu sync.Mutex
	prev := -1
	var loop restartLoop
	return func(ctx context.Context) (check.Status, string) {
		r := o.runner()
		if r == nil {
			return check.StatusUnknown, "systemd unavailable"
		}
		units, err := discover.ShowUnits(ctx, r, []string{unitName})
		if err != nil {
			return check.StatusUnknown, "systemctl show failed: " + err.Error()
		}
		// systemctl show answers with the unit's real Id: "nginx" shows
		// nginx.service, and an alias shows the unit it names. Asked for one
		// unit, the single answer is that unit.
		var u discover.UnitState
		ok := false
		if len(units) == 1 {
			for _, v := range units {
				u, ok = v, true
			}
		} else {
			u, ok = units[unitName]
		}
		if !ok || u.LoadState == "not-found" {
			return check.StatusDown, "unit not found"
		}
		mu.Lock()
		last := prev
		prev = u.NRestarts
		up := 0
		if last >= 0 && u.NRestarts > last {
			up = u.NRestarts - last
		}
		runs, restarts := loop.note(o.now(), up)
		mu.Unlock()
		desc := fmt.Sprintf("%s (%s)", u.ActiveState, u.SubState)
		switch u.ActiveState {
		case "active", "reloading":
		case "activating":
			// A unit that is starting is a Warning. "auto-restart" is a unit
			// that failed and waits to be restarted: a crash loop spends most
			// of its time there, so it stays Down.
			// Every other activating substate (start-pre, start, mount's
			// "mounting", socket's "start-chown", ...) is a Warning.
			if strings.HasPrefix(u.SubState, "auto-restart") { // auto-restart, auto-restart-queued
				return check.StatusDown, desc
			}
			return check.StatusWarning, desc
		default:
			return check.StatusDown, desc
		}
		if st, msg, ok := loopResult(runs, restarts, desc); ok {
			return st, msg
		}
		if last >= 0 && u.NRestarts > last {
			return check.StatusWarning, fmt.Sprintf("restarted (%d restarts)", u.NRestarts)
		}
		return check.StatusUp, desc
	}
}
