// Package server wires checks, evaluation, incidents and notifications into
// the running Uptight server.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/forecast"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

// seedResults reads a check's stored results for an intermittent window
// seed; a variable so tests can make it fail.
var seedResults = (*store.Store).QueryResults

// dbTimeout bounds every database call made by HandleResult and Resolve, so a
// hung database can't stall checking. A variable so tests can shorten it.
var dbTimeout = 10 * time.Second

// withDB runs one database call under ctx's values and deadline but not its
// cancellation, bounded by dbTimeout. An agent push's work thus ends by the
// request deadline, while a client going away never cuts a write short.
func withDB(ctx context.Context, f func(ctx context.Context) error) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	defer cancel()
	if dl, ok := ctx.Deadline(); ok {
		var cancelDL context.CancelFunc
		dctx, cancelDL = context.WithDeadline(dctx, dl)
		defer cancelDL()
	}
	return f(dctx)
}

// Runtime is the live, applied configuration. It is immutable once published.
type Runtime struct {
	// Config is the raw (un-interpolated) config: git merged with the UI set.
	Config *config.Config
	// GitConfig is the raw git config as loaded, before the merge.
	GitConfig *config.Config
	// UIConfig is the decoded live UI set, before the merge.
	UIConfig *config.Config
	// Checks, Settings and CheckIDs include the synthetic uptight-config check.
	Checks   map[string]config.Check
	Settings map[string]config.Settings
	CheckIDs map[string]int64
	Router   *alert.Router
	// Services is compiled from Config.Services. A nil Services behaves like
	// one with no services.
	Services *agents.Services
	Senders  map[string]alert.Sender
	Scrubber *secrets.Scrubber
	Revision string
	// Maintenance is Config.Maintenance: the windows that mute matching
	// checks while active.
	Maintenance []config.Maintenance
	// Escalations and OnCall are Config.Escalations and Config.OnCall by
	// name; ChannelSet is every configured channel name.
	Escalations map[string]config.Escalation
	OnCall      map[string]config.OnCall
	ChannelSet  map[string]bool
	// MaintenanceAnnounce is Config.MaintenanceAnnounce: the default
	// channels of deploy window announcements.
	MaintenanceAnnounce []string
	// Fingerprints is every config check's checkFingerprint, and ChangedAt
	// when a reload on this node last added or changed it (see
	// configquiet.go). A check missing from ChangedAt has no quiet.
	Fingerprints map[string]string
	ChangedAt    map[string]time.Time
	// Sources are the host data sources by name, interpolated (tokens and
	// headers hold their secrets).
	Sources map[string]config.Source
}

// RouteCheck computes rt's alert route for c at level.
func (rt *Runtime) RouteCheck(c config.Check, level check.Status) alert.Route {
	if rt == nil || rt.Router == nil {
		return alert.Route{}
	}
	subj := alert.Subject{
		Check: c.Name, Type: c.Type, Env: c.Env, Severity: c.Severity,
		Tags: c.Tags, Services: rt.Services.Of(c), Level: level,
	}
	return rt.Router.Route(subj, c.ExtraChannels)
}

// certHoldEntry is a check's sticky cert warning and the target it was
// made for (Judgment call g).
type certHoldEntry struct {
	hold   eval.CertHold
	target string
}

// certTarget identifies what c connects to: type, url, host, port,
// server_name and, for http-flow, every step URL.
func certTarget(c config.Check) string {
	t := c.Type + "|" + c.URL + "|" + c.Host + "|" + strconv.Itoa(c.Port) + "|" + c.ServerName
	if c.Type == "http-flow" {
		for _, s := range c.HTTPSteps() {
			t += "|" + s.URL
		}
	}
	return t
}

// openIncident is the in-memory view of a check's unresolved incident.
type openIncident struct {
	id    int64
	level check.Status
	// intermittent marks an INTERMITTENT warning; message and openedAt are
	// the incident's.
	intermittent bool
	message      string
	openedAt     time.Time
}

// openOf is inc's openIncident.
func openOf(inc store.Incident) openIncident {
	return openIncident{id: inc.ID, level: inc.Level, intermittent: inc.Intermittent, message: inc.Message,
		openedAt: inc.OpenedAt}
}

// Engine turns check results into stored results, state changes and
// incident actions.
type Engine struct {
	st       *store.Store
	rt       func() *Runtime
	reg      func() *agents.Registry
	linkBase string
	// muted reports whether a check is muted (by a mute or a maintenance
	// window) at a time; nil means nothing is muted.
	muted func(name string, c config.Check, services []string, at time.Time) bool
	// fence returns the fence for incident writes and false when this node
	// may not write them; nil is unfenced.
	fence func() (*store.Fence, bool)

	mu     sync.Mutex // guards the maps below
	locks  map[string]*sync.Mutex
	states map[string]eval.State
	open   map[string]openIncident
	// disks is each disk check's latest measurement. It is memory only:
	// up results store no detail, so it is empty after a restart until the
	// next result.
	disks map[string]check.DiskInfo
	// hosts is each cpu, memory and io check's latest measurement, warm-up
	// results included; memory only, like disks.
	hosts map[string]check.HostInfo
	// latest is each check's latest kind detail (latestinfo.go), up results
	// included; memory only and leader only, like disks.
	latest map[string]any
	// infoOf picks the detail latest keeps from a scrubbed result;
	// NewEngine sets it to latestInfo.
	infoOf func(check.Result) any
	// certHolds is the sticky cert warnings per check (eval.ApplyCertHold);
	// memory only, leader only.
	certHolds map[string]certHoldEntry
	// probes is each run_from check's per-location state; memory only,
	// leader only. The map is read and written only under mu (probeStateFor,
	// dropProbeState); a probeState's contents only under the check's lock.
	probes map[string]*probeState
	// windows is each plain check's recent runs (no run_from), seeded from
	// the stored results on first use in a leader term.
	windows map[string]eval.Window
	// resetAt is when resolveLocked reset each check's state this term: a
	// floor for every seed's lower bound (Judgment call r).
	resetAt map[string]time.Time
	// intermittentIn is each check's last evaluated IntermittentInput, for
	// the check detail.
	intermittentIn map[string]eval.IntermittentInput

	// locs returns a run_from check's locations (agents.Manager's
	// ProbeLocations); nil means none are ever ready.
	locs func(name string) (set agents.LocationSet, ok, ready bool)
	// silent reports whether an agent is silent at a time; nil means never.
	silent func(agentID string, now time.Time) bool
	// pushInterval is the hub's agents.push_interval.
	pushInterval func() time.Duration
	// now is the engine clock of the run_from staleness rules.
	now func() time.Time
	// central finds a live central-owned check (a vulnerability alert);
	// nil means none.
	central func(name string) (liveCheck, bool)
	// agentTags returns the effective tags of agentID for stored-check
	// fallback routing when a check is no longer in Registry. nil means none.
	agentTags func(ctx context.Context, agentID string) map[string]string
	// serviceGroup returns the group_alerts service spec for a check, or nil.
	serviceGroup func(c config.Check) *store.ServiceGroupSpec

	// forecasts is each disk check's latest fill-time forecast, by check
	// name (forecast.go); nil until the first refresh. Memory only and
	// leader only: each leader term computes its own.
	forecasts atomic.Pointer[map[string]forecast.Disk]
}

// NewEngine returns an Engine reading the live runtime from rt and the live
// agent checks from reg (nil means no registry). linkBase is the public URL
// prefix for check links; empty means no links.
func NewEngine(st *store.Store, rt func() *Runtime, reg func() *agents.Registry, linkBase string) *Engine {
	return &Engine{
		st: st, rt: rt, reg: reg, linkBase: linkBase,
		locks:          map[string]*sync.Mutex{},
		states:         map[string]eval.State{},
		open:           map[string]openIncident{},
		disks:          map[string]check.DiskInfo{},
		hosts:          map[string]check.HostInfo{},
		latest:         map[string]any{},
		infoOf:         latestInfo,
		certHolds:      map[string]certHoldEntry{},
		probes:         map[string]*probeState{},
		windows:        map[string]eval.Window{},
		resetAt:        map[string]time.Time{},
		intermittentIn: map[string]eval.IntermittentInput{},
		now:            time.Now,
		pushInterval:   func() time.Duration { return 15 * time.Second },
	}
}

// Load restores evaluator states and open incidents from the store.
func (e *Engine) Load(ctx context.Context) error {
	states, err := e.st.LoadStates(ctx)
	if err != nil {
		return err
	}
	incs, err := e.st.OpenIncidents(ctx)
	if err != nil {
		return err
	}
	open := make(map[string]openIncident, len(incs))
	for name, inc := range incs {
		open[name] = openOf(inc)
	}
	e.mu.Lock()
	e.states, e.open = states, open
	// Disk measurements are memory only: drop any left from an earlier term
	// as leader, as a restart would.
	e.disks = map[string]check.DiskInfo{}
	e.hosts = map[string]check.HostInfo{}
	// So is the latest kind detail: blank after a failover until each
	// check's next result.
	e.latest = map[string]any{}
	// Cert holds are memory only too: a new term starts without any.
	e.certHolds = map[string]certHoldEntry{}
	// So are the run_from locations: every location is pending again.
	e.probes = map[string]*probeState{}
	// The intermittent windows are a term cache: a new term reseeds them
	// from the stored results.
	e.windows = map[string]eval.Window{}
	e.resetAt = map[string]time.Time{}
	e.intermittentIn = map[string]eval.IntermittentInput{}
	e.mu.Unlock()
	return nil
}

// Snapshot returns a check's evaluator state and the id of its open incident
// (0 when none). ok is false when the engine has no state for the check.
func (e *Engine) Snapshot(name string) (state eval.State, openID int64, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	state, ok = e.states[name]
	return state, e.open[name].id, ok
}

// Snapshot is a check's evaluator state and its open incident (OpenID 0
// and Level unknown when none).
type Snapshot struct {
	State  eval.State
	OpenID int64
	Level  check.Status
	// Intermittent is true when the open incident is an INTERMITTENT
	// warning; OpenMessage and OpenedAt are the open incident's (zero when
	// none).
	Intermittent bool
	OpenMessage  string
	OpenedAt     time.Time
}

// SnapshotAll returns the Snapshot of every check the engine has a state or
// an open incident for, under one lock.
func (e *Engine) SnapshotAll() map[string]Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]Snapshot, len(e.states))
	for name, st := range e.states {
		out[name] = Snapshot{State: st}
	}
	for name, inc := range e.open {
		sn := out[name]
		sn.OpenID, sn.Level = inc.id, inc.level
		sn.Intermittent, sn.OpenMessage, sn.OpenedAt = inc.intermittent, inc.message, inc.openedAt
		out[name] = sn
	}
	return out
}

// OpenChecks returns the names of the checks with an open incident.
func (e *Engine) OpenChecks() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make([]string, 0, len(e.open))
	for name := range e.open {
		names = append(names, name)
	}
	return names
}

func (e *Engine) openInfo(name string) (openIncident, check.Status, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	open, ok := e.open[name]
	return open, e.states[name].Status, ok
}

// leaderFence is the fence for incident writes; (nil, true) when unfenced.
func (e *Engine) leaderFence() (*store.Fence, bool) {
	if e.fence == nil {
		return nil, true
	}
	return e.fence()
}

// LatestDisk returns the latest disk measurement of check name. ok is false
// when its latest result carried none, or the engine has seen no result
// since it started.
func (e *Engine) LatestDisk(name string) (check.DiskInfo, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, ok := e.disks[name]
	return d, ok
}

// DiskForecast returns disk check name's latest fill-time forecast.
func (e *Engine) DiskForecast(name string) (forecast.Disk, bool) {
	m := e.forecasts.Load()
	if m == nil {
		return forecast.Disk{}, false
	}
	d, ok := (*m)[name]
	return d, ok
}

// SetForecasts replaces every disk forecast.
func (e *Engine) SetForecasts(m map[string]forecast.Disk) { e.forecasts.Store(&m) }

// forecastWarning returns er as a warning when er is an up disk result
// whose forecast expects a critical threshold within days (the check's
// forecast_warn_days; 0 is off), with the estimate added to its message.
// It needs edition.DiskForecastWarnings. Like a cert hold, it changes the
// evaluated result only: the stored history keeps the raw one.
func (e *Engine) forecastWarning(name string, days int, er check.Result) check.Result {
	if days <= 0 || er.Status != check.StatusUp || er.Disk == nil || !edition.Has(edition.DiskForecastWarnings) {
		return er
	}
	fc, ok := e.DiskForecast(name)
	if !ok {
		return er
	}
	msg, ok := fc.WarnWithin(days, er.Disk.UsedPct, er.Disk.InodesUsedPct)
	if !ok {
		return er
	}
	er.Status = check.StatusWarning
	er.Message += ", " + msg
	return er
}

// LatestHost returns the latest cpu, memory or io measurement of check
// name, as LatestDisk does for disks.
func (e *Engine) LatestHost(name string) (check.HostInfo, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.hosts[name]
	return h, ok
}

// setHost records r's host measurement as name's latest, or forgets it
// when r carries none.
func (e *Engine) setHost(name string, r check.Result) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.Host != nil {
		e.hosts[name] = *r.Host
	} else {
		delete(e.hosts, name)
	}
}

func (e *Engine) lockFor(name string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.locks[name]
	if !ok {
		l = &sync.Mutex{}
		e.locks[name] = l
	}
	return l
}

func (e *Engine) link(name string) string {
	if e.linkBase == "" {
		return ""
	}
	return e.linkBase + "/checks/" + name
}

// incidentLink is the link of escalation notifications: the incident's
// page, where it is acknowledged.
func (e *Engine) incidentLink(id int64) string {
	if e.linkBase == "" {
		return ""
	}
	return e.linkBase + "/incidents/" + strconv.FormatInt(id, 10)
}

// groupLink is the link of group notifications: the incidents page.
func (e *Engine) groupLink() string {
	if e.linkBase == "" {
		return ""
	}
	return e.linkBase + "/incidents"
}

type resultDetail struct {
	Steps []check.StepResult `json:"steps"`
	Certs []check.CertInfo   `json:"certs"`
	Disk  *check.DiskInfo    `json:"disk,omitempty"`
	Host  *check.HostInfo    `json:"host,omitempty"`
	// Location is the run_from location of a probe result.
	Location string `json:"location,omitempty"`
}

// liveCheck is a check found by lookup.
type liveCheck struct {
	check    config.Check
	settings config.Settings
	id       int64
}

// lookup finds name in rt, then in the registry, then among the central
// checks.
func (e *Engine) lookup(rt *Runtime, name string) (liveCheck, bool) {
	if c, ok := rt.Checks[name]; ok {
		return liveCheck{check: c, settings: rt.Settings[name], id: rt.CheckIDs[name]}, true
	}
	if e.reg != nil {
		if ci, ok := e.reg().Get(name); ok {
			return liveCheck{check: ci.Check, settings: ci.Settings, id: ci.ID}, true
		}
	}
	if e.central != nil {
		return e.central(name)
	}
	return liveCheck{}, false
}

func (e *Engine) serviceGroupSpec(c config.Check) *store.ServiceGroupSpec {
	if e.serviceGroup != nil {
		return e.serviceGroup(c)
	}
	rt := e.rt()
	if rt == nil || rt.Services == nil {
		return nil
	}
	svc, ok := rt.Services.GroupingService(c)
	if !ok {
		return nil
	}
	total := 0
	for _, mc := range rt.Checks {
		if svc.HasMember(mc) {
			total++
		}
	}
	if reg := e.reg(); reg != nil {
		for _, name := range reg.Names() {
			if _, ok := rt.Checks[name]; ok {
				continue
			}
			if ci, ok := reg.Get(name); ok && svc.HasMember(ci.Check) {
				total++
			}
		}
	}
	return &store.ServiceGroupSpec{
		Name:            svc.Name,
		Display:         svc.Display,
		Total:           max(total, 1),
		MinUp:           svc.MinUp,
		CriticalMembers: slices.Clone(svc.CriticalMembers),
	}
}

func (e *Engine) liveRoute(name string, level check.Status, fallback *config.Check) *alert.Route {
	rt := e.rt()
	if rt == nil {
		return nil
	}
	if lc, ok := e.lookup(rt, name); ok {
		r := rt.RouteCheck(lc.check, level)
		return &r
	}
	if fallback != nil {
		r := rt.RouteCheck(*fallback, level)
		return &r
	}
	return nil
}

// storedCheck reconstructs a check's routing config from the checks table when
// it is no longer present in the live runtime, agent Registry, or central sets.
func (e *Engine) storedCheck(ctx context.Context, rt *Runtime, name string) (config.Check, bool) {
	sc, ok, err := e.st.CheckSpec(ctx, name)
	if err != nil || !ok {
		return config.Check{}, false
	}
	if sc.Owner == "agent" {
		c := config.Check{Name: sc.Name, Type: sc.Type, Env: sc.Env, Severity: sc.Severity}
		var ss agents.StoredSpec
		_ = json.Unmarshal(sc.Spec, &ss)
		var tags map[string]string
		if e.agentTags != nil && sc.AgentID != "" {
			tags = e.agentTags(ctx, sc.AgentID)
		}
		if ss.Source == "discovered" && len(ss.ItemTags) > 0 {
			tags = agents.MergeStoredItemTags(tags, ss.Kind, ss.ItemTags)
		}
		c.Tags = tags
		c.Env = sc.Env
		if ss.Source == "agent_check" && rt != nil && rt.Config != nil && tags["host"] != "" {
			for _, ac := range rt.Config.AgentChecks {
				if ac.Kind == ss.Kind && agents.AgentCheckName(tags["host"], ac.Name) == sc.Name {
					c.ExtraChannels = slices.Clone(ac.ExtraChannels)
					break
				}
			}
		}
		return c, true
	}
	var c config.Check
	_ = json.Unmarshal(sc.Spec, &c)
	c.Name = sc.Name
	if c.Type == "" {
		c.Type = sc.Type
	}
	if c.Env == "" {
		c.Env = sc.Env
	}
	if c.Severity == "" {
		c.Severity = sc.Severity
	}
	return c, true
}

// storeResult scrubs r, stores it as check id's history row and returns the
// scrubbed result. Storing is best effort: a failure is only logged. A loc
// (a run_from location's name) prefixes the stored message with "[loc] "
// and is the detail's location; the returned message has no prefix.
func (e *Engine) storeResult(ctx context.Context, rt *Runtime, name string, id int64, r check.Result, loc string) check.Result {
	if r.At.IsZero() {
		r.At = time.Now()
	}
	clean := func(s string) string { return check.CleanText(rt.Scrubber.Scrub(s)) }
	r.Message = clean(r.Message)
	r.Steps = slices.Clone(r.Steps)
	for i := range r.Steps {
		s := &r.Steps[i]
		s.Message, s.Body, s.URL = clean(s.Message), clean(s.Body), clean(s.URL)
		s.Name, s.Method = check.CleanText(s.Name), check.CleanText(s.Method)
		s.Timing = s.Timing.Sanitized()
	}
	r.Timing = r.Timing.Sanitized()
	if r.Disk != nil {
		d := *r.Disk
		d.Mount, d.FSType, d.Device = clean(d.Mount), clean(d.FSType), clean(d.Device)
		if r.Disk.InodesUsedPct != nil {
			d.InodesUsedPct = new(*r.Disk.InodesUsedPct)
		}
		r.Disk = &d
	}
	if r.Host != nil {
		h := *r.Host
		h.Source, h.Device = clean(h.Source), clean(h.Device)
		cp := func(p *int) *int {
			if p == nil {
				return nil
			}
			return new(*p)
		}
		h.Pct, h.PressurePct, h.OOMKills = cp(h.Pct), cp(h.PressurePct), cp(h.OOMKills)
		r.Host = &h
	}
	r.Container = cleanContainerInfo(r.Container, clean)

	row := store.ResultRow{
		Time: r.At, CheckID: id, Status: r.Status,
		LatencyMS: int(r.Latency / time.Millisecond), Message: r.Message,
		Timing: r.Timing,
	}
	if loc != "" {
		row.Message = "[" + loc + "] " + r.Message
	}
	if r.Status == check.StatusUp && r.Message != "" && rt != nil {
		if c, ok := rt.Checks[name]; ok && c.HasZipExpect() {
			row.KeepMessage = true
		}
	}
	// Kept for every status: the usage history (a disk's used and inode %,
	// a host check's main and pressure %).
	row.Value, row.Value2 = r.Values()
	if r.Status != check.StatusUp {
		d := resultDetail{Steps: r.Steps, Certs: r.Certs, Disk: r.Disk, Host: r.Host, Location: loc}
		if d.Steps == nil {
			d.Steps = []check.StepResult{}
		}
		if d.Certs == nil {
			d.Certs = []check.CertInfo{}
		}
		detail, err := json.Marshal(d)
		if err != nil {
			slog.Error("encode result detail", "check", name, "error", err)
		} else {
			row.Detail = detail
		}
	} else if loc != "" {
		// An up probe row keeps only its location, so a new leader can seed
		// each location's intermittent window (Judgment call d).
		detail, err := json.Marshal(struct {
			Location string `json:"location"`
		}{loc})
		if err == nil {
			row.Detail, row.KeepDetail = detail, true
		}
	}
	if err := withDB(ctx, func(ctx context.Context) error { return e.st.InsertResult(ctx, row) }); err != nil {
		// History is best effort; evaluation and alerting still proceed.
		slog.Error("store result", "check", name, "error", err)
	}
	return r
}

// RecordHistory stores r in name's history without evaluating it: no state
// change and no incident. Results for unknown checks are dropped. The
// database call follows withDB's rules for ctx.
func (e *Engine) RecordHistory(ctx context.Context, name string, r check.Result) {
	rt := e.rt()
	if rt == nil {
		return
	}
	lc, ok := e.lookup(rt, name)
	if !ok {
		return
	}
	e.storeResult(ctx, rt, name, lc.id, r, "")
}

// HandleResult stores r and advances the check's state and incident. It is
// safe to call concurrently; calls for the same check are serialised. The
// database calls follow withDB's rules for ctx. Off the leader the result is
// stored but not evaluated.
//
// A certificate-expiry warning is held for eval.CertHoldFor: up results in
// that window are evaluated as the held warning (the stored history keeps
// the raw result).
//
// A run_from check's result (from the scheduler, when run_from.central is
// set) is the central location's result: it goes to HandleProbeResult.
func (e *Engine) HandleResult(ctx context.Context, name string, r check.Result) {
	rt := e.rt()
	if rt == nil {
		return
	}
	lc, ok := e.lookup(rt, name)
	if !ok {
		return
	}
	c := lc.check
	if c.RunFrom != nil {
		// A plain window no longer applies: should the check lose run_from
		// in this term, it reseeds instead of counting stale runs.
		e.mu.Lock()
		delete(e.windows, name)
		delete(e.intermittentIn, name)
		// LatestInfo covers plain checks only.
		delete(e.latest, name)
		e.mu.Unlock()
		// HandleProbeResult takes the check lock itself and stores the row.
		e.HandleProbeResult(ctx, name, agents.Location{Key: agents.CentralLocation, Name: agents.CentralLocation}, r)
		return
	}
	// The check may have lost run_from: forget its locations.
	e.dropProbeState(name)
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()

	if r.Host != nil && r.Host.WarmingUp {
		// A cpu, memory or io check still collecting its first window: kept
		// only as the latest measurement. It is not stored, so an agent
		// restart does not dent the check's up %, and never evaluated, so it
		// neither opens, resolves nor changes an incident and never turns
		// into a "no data" warning.
		h := *r.Host
		h.Source = check.CleanText(rt.Scrubber.Scrub(h.Source))
		h.Device = check.CleanText(rt.Scrubber.Scrub(h.Device))
		r.Host = &h
		e.setHost(name, r)
		return
	}
	r = e.storeResult(ctx, rt, name, lc.id, r, "")
	fence, ok := e.leaderFence()
	if !ok {
		slog.Debug("not leader; result not evaluated", "check", name)
		return
	}
	// Before commit: the detail is the latest result's even when its
	// evaluation is not applied.
	e.setLatest(name, r)

	e.mu.Lock()
	ent := e.certHolds[name]
	e.mu.Unlock()

	set := lc.settings
	// A hold made for another target no longer applies (Judgment call g).
	target := certTarget(c)
	prev := ent.hold
	if ent.target != target {
		prev = eval.CertHold{}
	}
	// The effective warn days (config.Effective, or what an old agent
	// applies): the same value the checker evaluated the certificate with.
	warnDays := set.CertWarnDays
	er, hold := eval.ApplyCertHold(prev, cleanCertHosts(rt, r), warnDays, eval.CertHoldFor(set.Interval, set.Timeout))
	er = e.forecastWarning(name, set.ForecastWarnDays, er)

	spec := eval.IntermittentSpec(set.Intermittent)
	im := func(st eval.State) (eval.IntermittentInput, []check.StepResult) {
		in := e.plainIntermittent(ctx, name, lc.id, spec, set.Interval, st, r)
		if r.Status == check.StatusDown {
			return in, er.Steps
		}
		return in, nil
	}
	if _, _, ok := e.commit(ctx, rt, name, c, er,
		eval.Thresholds{Fail: set.FailThreshold, Recovery: set.RecoveryThreshold}, fence, false, im); !ok {
		return
	}

	if !hold.Until.IsZero() && !(prev.Active(r.At) && prev.WarnDays == warnDays) {
		slog.Info("cert hold set", "check", name, "until", hold.Until)
	}
	if er.Status != r.Status {
		slog.Debug("cert warning held", "check", name, "until", hold.Until)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if hold.Until.IsZero() {
		delete(e.certHolds, name)
	} else {
		e.certHolds[name] = certHoldEntry{hold: hold, target: target}
	}
	if r.Disk != nil {
		e.disks[name] = *r.Disk
	} else {
		delete(e.disks, name)
	}
	if r.Host != nil {
		e.hosts[name] = *r.Host
	} else {
		delete(e.hosts, name)
	}
}

// cleanCertHosts returns r with its certificate hosts scrubbed and cleaned:
// storeResult never cleans cert hosts, but a held message may be built from
// one and is persisted and alerted.
func cleanCertHosts(rt *Runtime, r check.Result) check.Result {
	r.Certs = slices.Clone(r.Certs)
	for i := range r.Certs {
		r.Certs[i].Host = check.CleanText(rt.Scrubber.Scrub(r.Certs[i].Host))
	}
	return r
}

// intermittentFunc returns the check's IntermittentInput for the post-Step
// state st, and the steps an intermittent open carries (those of the
// failed run it reports, when the latest run is that failure; else nil).
// It runs under the check's lock.
type intermittentFunc func(st eval.State) (eval.IntermittentInput, []check.StepResult)

// commit feeds er (already scrubbed and cert-held) into check name's state
// with thresholds th and applies the evaluation: the state change, flapping,
// routing, mutes and the incident action, retried once without steps. With
// flapIgnoresUnknown, a change to or from unknown does not count toward
// flapping (Judgment call aa). im (nil: none) gives the check's recent runs
// for its INTERMITTENT warning, which opens or resolves only while no
// status incident is open; a status open supersedes it. The caller holds
// the check's lock. ok is false when the evaluation was not applied.
func (e *Engine) commit(ctx context.Context, rt *Runtime, name string, c config.Check, er check.Result,
	th eval.Thresholds, fence *store.Fence, flapIgnoresUnknown bool, im intermittentFunc) (*store.Incident, eval.Action, bool) {
	e.mu.Lock()
	old, open := e.states[name], e.open[name]
	e.mu.Unlock()
	// statusOpen is a status (not intermittent) incident being open.
	statusOpen := open.id != 0 && !open.intermittent

	// An unknown result means the check could not look (a hung mount, a stale
	// observation, a missing secret). While no status incident is open it
	// counts as a warning, so a check that stays unknown for fail_threshold
	// results raises one instead of going unwatched in silence. An open
	// status incident is left as it is: not knowing never softens or
	// resolves it. The stored history keeps the raw unknown. A run_from
	// check's combined status (flapIgnoresUnknown) is exempt: it is unknown
	// only when every location is stale, and a silent probing agent must
	// never raise the check by itself; its heartbeat check alerts instead.
	if er.Status == check.StatusUnknown && !statusOpen && !flapIgnoresUnknown {
		er.Status = check.StatusWarning
		er.Message = "no data: " + er.Message
	}

	state, changed := eval.Step(old, er.Status, er.Message, er.At, th)
	flapChanged := changed
	if flapIgnoresUnknown {
		flapChanged = changed && old.Status != check.StatusUnknown && state.Status != check.StatusUnknown
	}
	state, edge := eval.Flap(state, flapChanged, er.At)
	var (
		in      eval.IntermittentInput
		imSteps []check.StepResult
	)
	if im != nil {
		in, imSteps = im(state)
	}

	act := eval.Action{Kind: eval.ActNone}
	supersede := false
	if changed {
		// Decide sees the status incident only: an open INTERMITTENT warning
		// never turns a down into an escalation.
		statusLevel := check.StatusUnknown
		if statusOpen {
			statusLevel = open.level
		}
		act = eval.Decide(statusLevel, state.Status)
		supersede = act.Kind == eval.ActOpen && open.intermittent
	}
	msg, steps, reason := er.Message, er.Steps, ""
	intermittent := false
	iedge := eval.IntermittentNone
	if im != nil && act.Kind == eval.ActNone && !statusOpen {
		iedge = eval.DecideIntermittent(in, state, false, open.intermittent)
		switch iedge {
		case eval.IntermittentOpen:
			act = eval.Action{Kind: eval.ActOpen, Level: check.StatusWarning}
			intermittent, msg, steps = true, eval.IntermittentMessage(name, c.Env, in), imSteps
		case eval.IntermittentResolve:
			act = eval.Action{Kind: eval.ActResolve}
			intermittent = true
			reason = eval.IntermittentClearedMessage(name, c.Env, in.Spec.Of)
			if !in.Spec.Enabled {
				reason = eval.IntermittentOffMessage(name, c.Env)
			}
		}
	}

	subj := alert.Subject{Check: name, Type: c.Type, Env: c.Env, Severity: c.Severity, Tags: c.Tags,
		Level: state.Status}
	if iedge != eval.IntermittentNone {
		subj.Level = check.StatusWarning
	}
	var route alert.Route
	hasRoute := false
	muted := false
	if changed || edge != eval.FlapNone || iedge != eval.IntermittentNone {
		// Services only matter for routing and mutes, which only a state
		// change, a flapping start or end, or an intermittent edge needs.
		subj.Services = rt.Services.Of(c)
		muted = e.muted != nil && e.muted(name, c, subj.Services, er.At)
		// When flapping ends with no open incident and no action, the check is
		// UP so subj.Level would miss level-scoped rules (e.g. level: [down]);
		// leave hasRoute false so flapEnd uses alert_groups.channels, which
		// syncOpenIncidentRoutes maintains at the group's level.
		if open.id != 0 || act.Kind != eval.ActNone || edge != eval.FlapEnd {
			routeSubj := subj
			if (act.Kind == eval.ActResolve || act.Kind == eval.ActNone) && open.id != 0 {
				routeSubj.Level = open.level
			}
			route = rt.Router.Route(routeSubj, c.ExtraChannels)
			hasRoute = true
		}
	}
	var svcGroup *store.ServiceGroupSpec
	if act.Kind != eval.ActNone && !intermittent {
		svcGroup = e.serviceGroupSpec(c)
	}
	ev := store.Evaluation{
		Subject: subj, State: state, Action: act, At: er.At, Message: msg,
		Steps: steps, ResolveReason: reason, Route: route, HasRoute: hasRoute, Link: e.link(name), Muted: muted, Fence: fence,
		GroupLink: e.groupLink(), Flap: edge, Intermittent: intermittent, Supersede: supersede,
		ServiceGroup: svcGroup,
	}
	apply := func() (inc *store.Incident, err error) {
		err = withDB(ctx, func(ctx context.Context) error {
			inc, err = e.st.ApplyEvaluation(ctx, ev)
			return err
		})
		return inc, err
	}
	inc, err := apply()
	if errors.Is(err, store.ErrNotLeader) {
		slog.Warn("not leader; result not evaluated", "check", name)
		return nil, act, false
	}
	if err != nil {
		slog.Error("apply evaluation", "check", name, "error", err)
		if len(ev.Steps) == 0 {
			e.resync(ctx, name)
			return nil, act, false
		}
		// Retry once without the step details so the incident and its alert
		// still go out.
		ev.Steps = nil
		if inc, err = apply(); err != nil {
			slog.Error("apply evaluation without steps", "check", name, "error", err)
			e.resync(ctx, name)
			return nil, act, false
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.states[name] = state
	if im != nil {
		e.intermittentIn[name] = in
	}
	switch act.Kind {
	case eval.ActOpen, eval.ActEscalate, eval.ActDeescalate:
		// An open replaces a superseded intermittent incident.
		e.open[name] = openOf(*inc)
	case eval.ActResolve:
		delete(e.open, name)
	}
	return inc, act, true
}

// plainIntermittent is the IntermittentInput of the plain (no run_from)
// check name, id, for the post-Step state st after the scrubbed raw result
// r: r is pushed onto the check's window, which is seeded from the stored
// results on first use in the term. interval is the check's effective
// interval. The caller holds the check's lock.
func (e *Engine) plainIntermittent(ctx context.Context, name string, id int64, spec eval.IntermittentSpec,
	interval time.Duration, st eval.State, r check.Result) eval.IntermittentInput {
	if !spec.Enabled || !eval.IntermittentEligible(st) {
		e.mu.Lock()
		delete(e.windows, name)
		e.mu.Unlock()
		return eval.IntermittentInput{Spec: spec}
	}
	e.mu.Lock()
	w, ok := e.windows[name]
	reset := e.resetAt[name]
	e.mu.Unlock()
	if !ok {
		w = e.seedWindow(ctx, name, id, e.seedFrom(st, spec, interval, r.At, reset), r.At, eval.MaxIntermittentOf,
			false)[""]
	}
	w = w.Push(eval.RunOf(r.Status, r.Message, r.At))
	e.mu.Lock()
	e.windows[name] = w
	e.mu.Unlock()
	t := w.Tally(st.Since, spec.Of)
	return eval.IntermittentInput{Spec: spec, Tripped: t.Tripped(spec), Clean: w.Tally(time.Time{}, spec.Of).Clean(spec), Tally: t}
}

// seedFrom is the lower bound of a window seed at at: the earlier of
// st.Since and at - 2 × of × interval (only the latter for a
// never-confirmed state), never before reset (Judgment call r). It is
// truncated to the microsecond. Runs before st.Since never trip (the
// tally for Tripped starts at st.Since), but they count toward Clean, so a
// new leader resolves after the same clean runs as the old one would have.
func (e *Engine) seedFrom(st eval.State, spec eval.IntermittentSpec, interval time.Duration, at, reset time.Time) time.Time {
	from := at.Add(-2 * time.Duration(spec.Of) * max(interval, time.Second))
	if !st.Since.IsZero() && st.Since.Before(from) {
		from = st.Since
	}
	if reset.After(from) {
		from = reset
	}
	return from.Truncate(time.Microsecond)
}

// seedWindow reads check id's stored results with from <= time < to (both
// truncated to the microsecond), at most limit, into windows oldest first,
// by run_from location ("" for every row of a plain check). With byLocation, a row is filed under its
// detail's location and its "[loc] " message prefix is dropped; the rows up
// to and including the newest row without a location are ignored: 0.9.0
// wrote a probe's up rows without one, so its history would hold a
// location's failures but not the passes between them. A failed read is
// logged and gives no windows. It must not be called with e.mu held.
func (e *Engine) seedWindow(ctx context.Context, name string, id int64, from, to time.Time, limit int,
	byLocation bool) map[string]eval.Window {
	var recs []store.ResultRecord
	err := withDB(ctx, func(ctx context.Context) (err error) {
		recs, err = seedResults(e.st, ctx, id, store.ResultQuery{From: from.Truncate(time.Microsecond),
			To: to.Truncate(time.Microsecond), Limit: limit})
		return err
	})
	out := map[string]eval.Window{}
	if err != nil {
		slog.Error("seed intermittent window", "check", name, "error", err)
		return out
	}
	keys := make([]string, len(recs))
	if byLocation {
		// recs is newest first: cut at the newest row without a location.
		for i, rec := range recs {
			if keys[i] = rowLocation(rec.Detail); keys[i] == "" {
				recs = recs[:i]
				break
			}
		}
	}
	for i := len(recs) - 1; i >= 0; i-- {
		rec, key := recs[i], keys[i]
		msg := rec.Message
		if key != "" {
			msg = strings.TrimPrefix(msg, "["+key+"] ")
		}
		out[key] = out[key].Push(eval.RunOf(rec.Status, msg, rec.Time))
	}
	return out
}

// rowLocation is a stored result detail's run_from location; "" when it has
// none.
func rowLocation(detail json.RawMessage) string {
	var d struct {
		Location string `json:"location"`
	}
	if len(detail) == 0 || json.Unmarshal(detail, &d) != nil {
		return ""
	}
	return d.Location
}

// IntermittentView is an open intermittent incident on the check detail.
type IntermittentView struct {
	IncidentID    int64      `json:"incident_id"`
	OpenedAt      time.Time  `json:"opened_at"`
	Message       string     `json:"message"`         // the incident's message
	Failures      int        `json:"failures"`        // failed runs among Runs
	Runs          int        `json:"runs"`            // 0 until this leader evaluated a result
	Of            int        `json:"of"`              // the window size
	Location      string     `json:"location"`        // run_from only: the reported location
	LastFailure   string     `json:"last_failure"`    // the newest failed run's message
	LastFailureAt *time.Time `json:"last_failure_at"` // and its time; null when none counted
}

// IntermittentState is name's open intermittent incident and its latest
// counts; ok is false when name has no open intermittent incident.
func (e *Engine) IntermittentState(name string) (IntermittentView, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	inc := e.open[name]
	if inc.id == 0 || !inc.intermittent {
		return IntermittentView{}, false
	}
	in := e.intermittentIn[name]
	v := IntermittentView{IncidentID: inc.id, OpenedAt: inc.openedAt.UTC(), Message: inc.message,
		Failures: in.Tally.Failures, Runs: in.Tally.Runs, Of: in.Spec.Of, Location: in.Location,
		LastFailure: in.Tally.LastFailure.Message}
	if at := in.Tally.LastFailure.At; !at.IsZero() {
		v.LastFailureAt = new(at.UTC())
	}
	return v, true
}

// resync replaces name's in-memory state and open incident with the
// database's after a failed write. A write can commit without the engine
// learning of it (a deadline during COMMIT, a dropped connection); from then
// on the engine would decide from a state the database does not have, and
// every later action would fail or be skipped. The caller holds name's lock.
func (e *Engine) resync(ctx context.Context, name string) {
	var (
		st  eval.State
		inc *store.Incident
		ok  bool
	)
	err := withDB(ctx, func(ctx context.Context) (err error) {
		st, inc, ok, err = e.st.LoadState(ctx, name)
		return err
	})
	if err != nil {
		slog.Error("reload check state after a failed write", "check", name, "error", err)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if ok {
		e.states[name] = st
	} else {
		delete(e.states, name)
	}
	if inc != nil {
		e.open[name] = openOf(*inc)
	} else {
		delete(e.open, name)
	}
}

// Release sends the notification a mute held back for name's open incident,
// at at and at its current level, and clears the hold. It does nothing when
// name has no open incident or nothing is held. Off the leader it returns
// store.ErrNotLeader.
func (e *Engine) Release(ctx context.Context, name string, at time.Time) error {
	fence, ok := e.leaderFence()
	if !ok {
		return store.ErrNotLeader
	}
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()

	e.mu.Lock()
	open := e.open[name]
	e.mu.Unlock()
	if open.id == 0 {
		return nil
	}
	liveRoute := e.liveRoute(name, open.level, nil)
	var svcGroup *store.ServiceGroupSpec
	if rt := e.rt(); rt != nil {
		if lc, ok := e.lookup(rt, name); ok {
			svcGroup = e.serviceGroupSpec(lc.check)
		}
	}
	return withDB(ctx, func(ctx context.Context) error {
		_, err := e.st.ReleaseIncidentServiceRouted(ctx, open.id, at, e.link(name), e.groupLink(), liveRoute, svcGroup, fence)
		return err
	})
}

// AnnounceFlapping announces name's flapping group if its start was muted and
// name still has an open member incident (store.AnnounceFlapping). The
// release sweep calls it once name is no longer muted. Off the leader it
// returns store.ErrNotLeader.
func (e *Engine) AnnounceFlapping(ctx context.Context, name string, at time.Time) error {
	fence, ok := e.leaderFence()
	if !ok {
		return store.ErrNotLeader
	}
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()
	e.mu.Lock()
	open := e.open[name]
	e.mu.Unlock()
	liveRoute := e.liveRoute(name, open.level, nil)
	return withDB(ctx, func(ctx context.Context) error {
		_, err := e.st.AnnounceFlappingRouted(ctx, name, at, e.groupLink(), liveRoute, fence)
		return err
	})
}

// Resolve resolves name's open incident (if any) with reason, ends its
// flapping (if any) and forgets its state, its run_from locations included.
// c, when non-nil, describes the check for alert text; otherwise the store
// reads it from the checks table.
// The database call ignores ctx's cancellation and is bounded by dbTimeout.
// Off the leader it returns store.ErrNotLeader.
func (e *Engine) Resolve(ctx context.Context, name, reason string, at time.Time, c *config.Check) error {
	fence, ok := e.leaderFence()
	if !ok {
		return store.ErrNotLeader
	}
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()
	if err := e.resolveLocked(ctx, name, reason, at, c, fence); err != nil {
		return err
	}
	e.dropProbeState(name)
	return nil
}

// resolveLocked is Resolve's incident and state work under fence, with the
// check's lock held. It leaves the run_from locations alone.
func (e *Engine) resolveLocked(ctx context.Context, name, reason string, at time.Time, c *config.Check, fence *store.Fence) error {
	e.mu.Lock()
	open, isOpen := e.open[name]
	e.mu.Unlock()

	act := eval.Action{Kind: eval.ActNone}
	if isOpen {
		act.Kind = eval.ActResolve
	}
	subj := alert.Subject{Check: name}
	if c != nil {
		subj = alert.Subject{Check: name, Type: c.Type, Env: c.Env, Severity: c.Severity, Tags: c.Tags}
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	defer cancel()
	var route alert.Route
	hasRoute := false
	var svcGroup *store.ServiceGroupSpec
	if isOpen {
		cfgCopy := c
		if cfgCopy == nil {
			if rt := e.rt(); rt != nil {
				if lc, ok := e.lookup(rt, name); ok {
					cfgCopy = &lc.check
				} else if parsed, ok := e.storedCheck(dctx, rt, name); ok {
					cfgCopy = &parsed
				}
			}
		}
		if r := e.liveRoute(name, open.level, cfgCopy); r != nil {
			route, hasRoute = *r, true
		}
		if cfgCopy != nil {
			svcGroup = e.serviceGroupSpec(*cfgCopy)
		}
	}
	// Forgetting the state also ends any flapping: FlapEnd resolves the
	// check's flapping group and tells receivers that heard "flapping" (it
	// does nothing when the check has no unresolved flapping group).
	if _, err := e.st.ApplyEvaluation(dctx, store.Evaluation{
		Subject: subj, State: eval.State{}, Action: act, At: at, ResolveReason: reason,
		Route: route, HasRoute: hasRoute, Fence: fence,
		GroupLink: e.groupLink(), Flap: eval.FlapEnd, ServiceGroup: svcGroup,
		Quiet: store.QuietResolveFrom(ctx),
	}); err != nil {
		if !errors.Is(err, store.ErrNotLeader) {
			e.resync(dctx, name)
		}
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.states, name)
	delete(e.open, name)
	delete(e.disks, name)
	delete(e.hosts, name)
	delete(e.latest, name)
	delete(e.certHolds, name)
	// The reset state starts a new life: no seed this term reads a row from
	// before it (Judgment call r).
	delete(e.windows, name)
	delete(e.intermittentIn, name)
	e.resetAt[name] = at
	return nil
}
